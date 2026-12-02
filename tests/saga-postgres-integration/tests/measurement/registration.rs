use crate::{
    core_fixture::{definition, history_capacity},
    pg,
    recipe::Recipe,
    support::*,
};
use anyhow::{Result, ensure};
use rss_saga::{Definition, Scope, Store};
use serde::Deserialize;
use sqlx::{Postgres, Transaction, types::Json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{Layer, layer::Context as TraceContext, prelude::*};

#[derive(Deserialize)]
struct Load {
    populations: Vec<u32>,
    registrations: u32,
}
#[derive(Default, Clone)]
struct Plans(Arc<Mutex<Vec<String>>>);
impl Visit for Plans {
    fn record_str(&mut self, f: &Field, v: &str) {
        if f.name() == "message" && v.contains("plan:") {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(v.to_owned())
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}
impl<S: Subscriber> Layer<S> for Plans {
    fn on_event(&self, event: &Event<'_>, _: TraceContext<'_, S>) {
        if event.metadata().target() == "sqlx::postgres::notice" {
            event.record(&mut self.clone())
        }
    }
}
async fn call(tx: &mut Transaction<'_, Postgres>, s: Scope, d: &Definition) -> Result<()> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(s.tenant().to_string())
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT rss_saga.register($1,$2,$3)")
        .bind(s.id())
        .bind(Json(d))
        .bind(Json(history_capacity()?))
        .execute(&mut **tx)
        .await?;
    Ok(())
}
async fn plan(db: &pg::Database, d: &Definition) -> Result<Vec<String>> {
    let mut tx = db.admin.begin().await?;
    sqlx::raw_sql("LOAD 'auto_explain'; SET LOCAL auto_explain.log_min_duration=0; SET LOCAL auto_explain.log_nested_statements=on;
        SET LOCAL auto_explain.log_analyze=on; SET LOCAL auto_explain.log_buffers=on; SET LOCAL auto_explain.log_level=notice;
        SET LOCAL ROLE saga_runtime;").execute(&mut *tx).await?;
    let capture = Plans::default();
    call(&mut tx, scope()?, d)
        .with_subscriber(tracing_subscriber::registry().with(capture.clone()))
        .await?;
    tx.rollback().await?;
    let plans = capture
        .0
        .lock()
        .map_err(|_| anyhow::anyhow!("plan recorder"))?
        .clone();
    ensure!(
        plans.iter().any(|p| p.contains("rss_saga.definitions")),
        "nested definition lookup plan missing"
    );
    Ok(plans)
}
async fn contention(
    db: &pg::Database,
    d: &Definition,
    store: &rss_saga_postgres::PgStore,
    run: &Run,
) -> Result<bool> {
    // Keep one successful warm registration uncommitted while another instance uses the same definition.
    let pool = db.login.pool().await?;
    let mut holder = pool.begin().await?;
    call(&mut holder, scope()?, d).await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await?;
    let c = run.control();
    let registration = store.register(scope()?, d, history_capacity()?, &c);
    tokio::pin!(registration);
    let waiting = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&db.admin)
            .await?;
            if waiting {
                return anyhow::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let blocked = tokio::select! {res=&mut registration=>{res?;false},res=waiting=>{res?;true}};
    holder.commit().await?;
    if blocked {
        registration.await?
    }
    Ok(blocked)
}
#[tokio::test]
#[ignore = "explicit baseline, populations, registration count and PG version"]
async fn registration_cost_by_population() -> Result<()> {
    pg::prove_with_budget(Duration::from_secs(180), run_measurement).await
}
async fn run_measurement(db: &pg::Database) -> Result<()> {
    let load = Recipe::<Load>::read(db).await?.load;
    ensure!(
        (2..=6).contains(&load.populations.len())
            && load.populations.windows(2).all(|p| p[0] < p[1])
            && load.populations.iter().all(|p| (1..=100000).contains(p))
            && (1..=1000).contains(&load.registrations),
        "unsupported workload"
    );
    let d = definition(&["one"])?;
    let run = Run::new();
    let store = store(db, &run).await?;
    let c = run.control();
    for n in load.populations {
        sqlx::query("TRUNCATE rss_saga.journal,rss_saga.instances,rss_saga.definitions")
            .execute(&db.admin)
            .await?;
        let first = scope()?;
        register(&store, first, &d, &run).await?;
        sqlx::query("INSERT INTO rss_saga.instances(tenant_id,saga_id,contract,version,history_entry_limit,history_byte_limit)
               SELECT tenant_id,gen_random_uuid(),contract,version,history_entry_limit,history_byte_limit
               FROM rss_saga.instances CROSS JOIN generate_series(2,$1) WHERE saga_id=$2").bind(i32::try_from(n)?).bind(first.id()).execute(&db.admin).await?;
        sqlx::query("ANALYZE rss_saga.instances")
            .execute(&db.admin)
            .await?;
        let plans = plan(db, &d).await?;
        let contended = contention(db, &d, &store, &run).await?;
        let clock = crate::core_fixture::Clock::new();
        use rss_saga::Timer as _;
        let start = clock.now();
        for _ in 0..load.registrations {
            store
                .register(scope()?, &d, history_capacity()?, &c)
                .await?;
        }
        let cost = clock.now().saturating_sub(start).as_secs_f64() / f64::from(load.registrations);
        let actual: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_saga.instances")
            .fetch_one(&db.admin)
            .await?;
        ensure!(
            actual == i64::from(n + 2 + load.registrations),
            "registration work differs"
        );
        println!(
            "{}",
            serde_json::json!({"population":n,"registrations":load.registrations,"seconds_per_registration":cost,"waited_on_holder":contended,"plans":plans})
        );
    }
    Ok(())
}
