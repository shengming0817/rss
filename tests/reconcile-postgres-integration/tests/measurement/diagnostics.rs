//! Single-scanner replay on a fresh copy of the load. Only this connection traces nested PG plans.
use super::{Configuration, Load};
use crate::pg;
use anyhow::{Context, ensure};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use std::sync::Mutex;
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{Layer, layer::SubscriberExt};

#[derive(Default)]
struct Work {
    plans: u64,
    target_visits: u64,
    multi_loop_target_nodes: u64,
    target_locks: u64,
    resource_locks: u64,
    shared_blocks: u64,
}
impl Work {
    fn plan(&mut self, query: &str, plan: &Value) {
        self.plans += 1;
        if query.starts_with("SELECT cardinality(claims),more") {
            self.shared_blocks +=
                number(plan, "Shared Hit Blocks") + number(plan, "Shared Read Blocks");
        }
        self.walk(plan);
    }
    fn walk(&mut self, node: &Value) {
        let rows = number(node, "Actual Rows");
        let loops = number(node, "Actual Loops");
        if node["Relation Name"] == "targets"
            && node["Node Type"]
                .as_str()
                .is_some_and(|k| k.ends_with("Scan"))
        {
            self.multi_loop_target_nodes += u64::from(loops > 1);
            self.target_visits += loops
                * (rows
                    + number(node, "Rows Removed by Filter")
                    + number(node, "Rows Removed by Index Recheck"));
        }
        if node["Node Type"] == "LockRows" {
            if scans(node, "targets") {
                self.target_locks += loops * rows;
            }
            if scans(node, "resources") {
                self.resource_locks += loops * rows;
            }
        }
        for child in children(node) {
            self.walk(child);
        }
    }
}
fn number(node: &Value, key: &str) -> u64 {
    node[key].as_u64().unwrap_or_default()
}
fn children(node: &Value) -> impl Iterator<Item = &Value> {
    node["Plans"].as_array().into_iter().flatten()
}
fn scans(node: &Value, table: &str) -> bool {
    node["Relation Name"] == table || children(node).any(|n| scans(n, table))
}
#[derive(Clone)]
struct Notices(std::sync::Arc<Mutex<anyhow::Result<Work>>>);
struct Notice<'a>(&'a Notices);
impl Visit for Notice<'_> {
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
    fn record_str(&mut self, field: &Field, message: &str) {
        if field.name() != "message" {
            return;
        }
        let Some((_, encoded)) = message.split_once("plan:\n") else {
            return;
        };
        let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(work) = state.as_mut() {
            let parsed = serde_json::from_str::<Value>(encoded)
                .map_err(anyhow::Error::from)
                .and_then(|v| {
                    let query = v["Query Text"]
                        .as_str()
                        .context("auto_explain missing query")?;
                    ensure!(
                        v["Plan"]["Actual Loops"].is_number(),
                        "auto_explain missing actual execution"
                    );
                    work.plan(query, &v["Plan"]);
                    Ok(())
                });
            if let Err(error) = parsed {
                *state = Err(error);
            }
        }
    }
}
impl<S: Subscriber> Layer<S> for Notices {
    fn on_event(&self, event: &Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == "sqlx::postgres::notice" {
            event.record(&mut Notice(self));
        }
    }
}
pub(super) async fn first(
    db: &pg::Database,
    load: &Load,
    cfg: &Configuration,
) -> anyhow::Result<Value> {
    let mut conn = PgConnection::connect_with(&db.admin.connect_options()).await?;
    sqlx::raw_sql("LOAD 'auto_explain';
        SET auto_explain.log_min_duration=0; SET auto_explain.log_nested_statements=on; SET auto_explain.log_analyze=on;
        SET auto_explain.log_buffers=on; SET auto_explain.log_timing=off;
        SET auto_explain.log_format=json; SET auto_explain.log_level=notice;
        SET SESSION AUTHORIZATION proof_writer;").execute(&mut conn).await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,false)")
        .bind(pg::TENANT)
        .execute(&mut conn)
        .await?;
    // Configure the superuser-only GUC before changing identity; keep timed worker connections uninstrumented.
    let notices = Notices(std::sync::Arc::new(Mutex::new(Ok(Work::default()))));
    let subscriber = tracing_subscriber::registry().with(notices.clone());
    let (calls,claims)=async {
        for call in 1..=load.calls_per_worker.get()*cfg.workers.get() {
            let (claims,more):(i32,bool)=sqlx::query_as("SELECT cardinality(claims),more FROM rss_reconcile.claim_due($1::uuid,'measure',$2,$3,60000)")
                .bind(pg::TENANT).bind(i32::try_from(cfg.claim_limit)?).bind(i32::try_from(cfg.scan_budget)?).fetch_one(&mut conn).await?;
            if claims>0 || (!more && load.independent==0) {return Ok((call,claims));}
        }
        anyhow::bail!("diagnostic call budget exhausted before first result")
    }.with_subscriber(subscriber).await?;
    conn.close().await?;
    let state = std::sync::Arc::try_unwrap(notices.0)
        .map_err(|_| anyhow::anyhow!("plan observer still active"))?;
    let work = state
        .into_inner()
        .map_err(|_| anyhow::anyhow!("plan observer interrupted"))??;
    ensure!(
        work.plans > 0 && work.shared_blocks > 0,
        "no nested PG execution evidence"
    );
    ensure!(
        claims == 0 || work.target_locks >= u64::try_from(claims)?,
        "missing PG target lock evidence"
    );
    Ok(
        json!({"calls":calls,"claims":claims,"nested_and_outer_plans":work.plans,"estimated_target_scan_row_visits":work.target_visits,"multi_loop_target_scan_nodes":work.multi_loop_target_nodes,
        "completed_target_row_locks":work.target_locks,"completed_resource_row_locks":work.resource_locks,"shared_blocks":work.shared_blocks}),
    )
}
