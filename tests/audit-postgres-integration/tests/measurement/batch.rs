use super::*;
use crate::pg_clock::TestClock;
use rss_audit_postgres::PgAudit;
use rss_request_context::Clock;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use tracing::{Event, Subscriber, instrument::WithSubscriber};
use tracing_subscriber::{
    Layer,
    layer::{Context as TraceContext, SubscriberExt},
};

struct Statements(Arc<AtomicU64>);
impl<S: Subscriber> Layer<S> for Statements {
    fn on_event(&self, event: &Event<'_>, _: TraceContext<'_, S>) {
        if event.metadata().target() == "sqlx::query" {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}
async fn docker(args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("docker")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(output.status.success(), "PG network counter unavailable");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
async fn transmitted(id: &str) -> anyhow::Result<u64> {
    Ok(
        docker(&["exec", id, "cat", "/sys/class/net/eth0/statistics/tx_bytes"])
            .await?
            .parse()?,
    )
}
#[tokio::test]
#[ignore = "requires a comparison revision, explicit load and actual configuration"]
async fn fresh_and_replay_cost_per_record() -> anyhow::Result<()> {
    pg::prove(&[support::AUDIT, support::LEDGER], run).await
}

async fn run(db: &pg::Database) -> anyhow::Result<()> {
    let load = Workload::read(db).await?;
    let rows = load.records()?;
    let cancel = CancellationToken::new();
    let c = support::control(&cancel)?;
    let store = PgAudit::new(db.writer.clone(), load.integrity()?, support::budget()?, &c).await?;
    let filter = format!("network={}", db.network.name());
    let id = docker(&["ps", "-q", "--filter", &filter]).await?;
    ensure!(
        !id.is_empty() && id.lines().count() == 1,
        "measurement requires one isolated PostgreSQL"
    );
    for (phase, inserted) in [("fresh", true), ("replay", false)] {
        let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
        let queries = Arc::new(AtomicU64::new(0));
        let trace = tracing_subscriber::registry().with(Statements(queries.clone()));
        let before = transmitted(&id).await?;
        let start = TestClock.now();
        let result = store
            .append_batch_in_transaction(&mut tx, store.try_admit(&rows)?, &c)
            .with_subscriber(trace)
            .await?;
        let elapsed = TestClock.now().saturating_duration_since(start);
        let rx = transmitted(&id)
            .await?
            .checked_sub(before)
            .context("server byte counter reset")?;
        tx.commit().await?;
        ensure!(
            result.len() == load.rows && result.iter().all(|r| r.inserted() == inserted),
            "unexpected completed work"
        );
        let statements = queries.load(Ordering::Relaxed);
        ensure!(
            statements > 0 && rx > 0,
            "measurement instrumentation produced no observations"
        );
        load.report(phase,json!({"completed":result.len(),"logical_canonical_bytes":rows.iter().map(|r|r.canonical_bytes().len()).sum::<usize>(),
                "sql_statements":statements,"server_tx_bytes":rx,"server_bytes_per_record":rx as f64/result.len() as f64,
                "statements_per_record":statements as f64/result.len() as f64,"append_us":elapsed.as_micros()}));
    }
    Ok(())
}
