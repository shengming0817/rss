/* rss-ci
[[risk_group]]
id = "reconcile-postgres.scan-cost"
owner_package = "rss-reconcile-postgres"
owns_containers = true
role = "measurement"
no_default_features = true
*/
#[path = "measurement/diagnostics.rs"]
mod diagnostics;
#[path = "measurement/lock_samples.rs"]
mod lock_samples;
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
pub mod support;
use anyhow::{Context, ensure};
use rss_reconcile::DurableStore;
use rss_reconcile_postgres::PgStore;
use serde::Deserialize;
use serde_json::json;
use std::{num::NonZeroU32, sync::Arc, time::Duration};
use support::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    baseline: String,
    load: Load,
    configuration: Configuration,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Load {
    layout: Layout,
    prefix: u32,
    independent: u32,
    calls_per_worker: NonZeroU32,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Layout {
    Future,
    HotHit,
    HotMiss,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    pg_version_num: i32,
    pool_connections: u32,
    workers: NonZeroU32,
    claim_limit: usize,
    scan_budget: u32,
}

async fn seed(
    db: &pg::Database,
    store: &PgStore,
    load: &Load,
    control: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<rss_reconcile::Scope> {
    sqlx::raw_sql("TRUNCATE rss_reconcile.target_resources,rss_reconcile.resources,rss_reconcile.targets,rss_reconcile.scans; ALTER SEQUENCE rss_reconcile.queue_tickets RESTART").execute(&db.admin).await?;
    let holder = target(pg::TENANT, "holder", "holder")?;
    wake(store, &holder, &["hot"], control).await?;
    let _holder = claim(store, &holder, control).await?;
    let head = target(pg::TENANT, "measure", "init")?;
    // Public wake creates the scope's scan row. Populate the fixed queue outside the timed interval.
    wake(store, &head, &[], control).await?;
    let mut tx = db.admin.begin().await?;
    sqlx::query("DELETE FROM rss_reconcile.targets WHERE reconciler='measure'")
        .execute(&mut *tx)
        .await?;
    let seconds = match load.layout {
        Layout::Future => 3600,
        Layout::HotHit => -3600,
        Layout::HotMiss => -7200,
    };
    sqlx::query("INSERT INTO rss_reconcile.targets(tenant_id,reconciler,entity,binding_revision,queue_ticket,next_run)
        SELECT $1::uuid,'measure',CASE WHEN i<=$2 THEN 'prefix-' ELSE 'cold-' END||i,1,nextval('rss_reconcile.queue_tickets'),
        now()+make_interval(secs=>CASE WHEN i<=$2 THEN $4::int ELSE -5400 END)
        FROM generate_series(1,$3::int) i ORDER BY i")
        .bind(pg::TENANT).bind(i32::try_from(load.prefix)?).bind(i32::try_from(load.prefix+load.independent)?).bind(seconds).execute(&mut *tx).await?;
    if !matches!(load.layout, Layout::Future) {
        sqlx::query("INSERT INTO rss_reconcile.target_resources(tenant_id,reconciler,entity,resource)
            SELECT tenant_id,reconciler,entity,'hot' FROM rss_reconcile.targets WHERE reconciler='measure' AND entity LIKE 'prefix-%'").execute(&mut *tx).await?;
    }
    sqlx::raw_sql("ANALYZE rss_reconcile.targets; ANALYZE rss_reconcile.target_resources; ANALYZE rss_reconcile.resources; ANALYZE rss_reconcile.scans").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(head.scope().clone())
}

#[derive(Default)]
struct Sample {
    calls: u64,
    empty: u64,
    claims: u64,
    first: Option<Duration>,
    no_more_responses: u64,
}

#[tokio::test]
#[ignore = "explicit paired PostgreSQL workload"]
async fn fixed_queue() -> anyhow::Result<()> {
    let raw = std::env::var("CI_MEASUREMENT")
        .context("explicit baseline, load and configuration required")?;
    let recipe: Recipe = serde_json::from_str(&raw)?;
    let cfg = &recipe.configuration;
    let load = &recipe.load;
    ensure!(
        recipe.baseline.len() == 40 && recipe.baseline.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid baseline SHA"
    );
    ensure!(
        load.prefix <= 100_000
            && load.independent <= 64
            && load.calls_per_worker.get() <= 2048
            && cfg.workers.get() <= 4
            && (1..=1024).contains(&cfg.claim_limit)
            && (1..=4096).contains(&cfg.scan_budget),
        "load outside fixture bounds"
    );
    ensure!(
        load.independent > 0 || cfg.workers.get() == 1,
        "empty-window measurement needs a single scanner"
    );
    pg::prove(&[SCHEMA], async |db| measure(db, &recipe, &raw).await).await
}

async fn measure(db: &pg::Database, recipe: &Recipe, raw: &str) -> anyhow::Result<()> {
    let cfg = &recipe.configuration;
    let load = &recipe.load;
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&db.admin)
        .await?;
    ensure!(
        version == cfg.pg_version_num
            && db.writer.options().get_max_connections() == cfg.pool_connections,
        "PG configuration mismatch"
    );
    let budget = Arc::new(Budget::default());
    let store = PgStore::new(db.writer.clone(), &budget.control()).await?;
    let scope = seed(db, &store, load, &budget.control()).await?;
    let lsn: String = sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text")
        .fetch_one(&db.admin)
        .await?;
    let start = budget.control().elapsed();
    let mut workers = tokio::task::JoinSet::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(cfg.workers.get() as usize));
    for _ in 0..cfg.workers.get() {
        let (budget, store, scope, barrier) = (
            budget.clone(),
            store.clone(),
            scope.clone(),
            barrier.clone(),
        );
        let (calls, limit, scan) = (
            load.calls_per_worker.get(),
            cfg.claim_limit,
            cfg.scan_budget,
        );
        workers.spawn(async move {
            let c = budget.control();
            let mut s = Sample::default();
            barrier.wait().await;
            for _ in 0..calls {
                let page = store.claim_due(&scope, limit, scan, LEASE, &c).await?;
                s.calls += 1;
                s.no_more_responses += u64::from(!page.more);
                s.empty += u64::from(page.claims.is_empty());
                for claim in page.claims {
                    ensure!(
                        claim.target().entity().starts_with("cold-"),
                        "blocked prefix acquired"
                    );
                    s.first.get_or_insert(c.elapsed() - start);
                    s.claims += 1;
                    store.release(&claim, &c).await?;
                }
            }
            anyhow::Ok(s)
        });
    }
    let mut total = Sample::default();
    while let Some(sample) = workers.join_next().await {
        let s = sample??;
        total.calls += s.calls;
        total.empty += s.empty;
        total.claims += s.claims;
        total.no_more_responses += s.no_more_responses;
        total.first = total.first.into_iter().chain(s.first).min();
    }
    let elapsed = budget.control().elapsed() - start;
    let wal: i64 = sqlx::query_scalar(
        "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::text::pg_lsn)::bigint",
    )
    .bind(lsn)
    .fetch_one(&db.admin)
    .await?;
    ensure!(
        if load.independent == 0 {
            total.claims == 0 && total.no_more_responses > 0
        } else {
            total.claims > 0
        },
        "workload did not reach its expected result"
    );
    seed(db, &store, load, &budget.control()).await?;
    let diagnostic = diagnostics::first(db, load, cfg).await?;
    seed(db, &store, load, &budget.control()).await?;
    let locks = lock_samples::replay(db, load, cfg).await?;
    println!(
        "{}",
        json!({"recipe":serde_json::from_str::<serde_json::Value>(raw)?,"calls":total.calls,"empty":total.empty,
            "claims":total.claims,"no_more_responses":total.no_more_responses,"first_claim_us":total.first.map(|v|v.as_micros()),
            "elapsed_us":elapsed.as_micros(),"cluster_wal_bytes":wal,"single_scanner_to_first_result":diagnostic,"lock_replay":locks})
    );
    Ok(())
}
