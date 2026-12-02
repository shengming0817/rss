use super::*;
use crate::pg_clock::TestClock;
use rss_audit_postgres::{PgAudit, WriteBudget};
use rss_request_context::Clock;
use std::{
    future::{Future, poll_fn},
    task::Poll,
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
#[ignore = "requires a comparison revision, explicit load and actual configuration"]
async fn waiter_capacity_and_pool_occupancy() -> anyhow::Result<()> {
    pg::prove(&[support::AUDIT, support::LEDGER], run).await
}

async fn run(db: &pg::Database) -> anyhow::Result<()> {
    let load = Workload::read(db).await?;
    let rows = load.records()?;
    let bytes = rows
        .iter()
        .map(|r| r.canonical_bytes().len())
        .sum::<usize>();
    let small = [support::record(pg::TENANT, "s", b"x")?];
    let limit = u32::try_from(bytes.max(small[0].canonical_bytes().len()))?;
    let capacity = WriteBudget::new(load.rows, limit, limit)?;
    let cancel = CancellationToken::new();
    let c = support::control(&cancel)?;
    let store = PgAudit::new(db.writer.clone(), load.integrity()?, capacity.clone(), &c).await?;
    let occupied = capacity.reserve(load.rows, bytes, &c).await?;
    let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
    let held = TestClock.now();
    let before = db.writer.size() as usize - db.writer.num_idle();
    let wait = TestClock.now();
    let mut waiter = Box::pin(capacity.reserve(1, small[0].canonical_bytes().len(), &c));
    poll_fn(|cx| {
        assert!(waiter.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let waiting = db.writer.size() as usize - db.writer.num_idle();
    ensure!(
        before == waiting,
        "queued capacity waiter occupied another connection"
    );
    let mut peak = current_rss().await?;
    let writers = async {
        let result = store
            .append_batch_in_transaction(&mut tx, occupied.bind(&rows)?, &c)
            .await?;
        ensure!(
            result.len() == rows.len() && result.iter().all(|r| r.inserted()),
            "large writer did not finish the declared load"
        );
        let granted = waiter.await?;
        let waited = TestClock.now().saturating_duration_since(wait);
        tx.commit().await?;
        let held_for = TestClock.now().saturating_duration_since(held);
        let mut next = pg::begin(&db.writer, pg::TENANT).await?;
        let result = store
            .append_batch_in_transaction(&mut next, granted.bind(&small)?, &c)
            .await?;
        ensure!(
            result.len() == 1 && result[0].inserted(),
            "small writer did not commit its record"
        );
        next.commit().await?;
        anyhow::Ok((waited, held_for))
    };
    let samples = async {
        let mut sample = tokio::time::interval(std::time::Duration::from_millis(25));
        loop {
            sample.tick().await;
            match current_rss().await {
                Ok(value) => peak = peak.max(value),
                Err(error) => break error,
            }
        }
    };
    let (waited, held_for) = tokio::select! {
        result = writers => result?,
        error = samples => return Err(error),
    };
    peak = peak.max(current_rss().await?);
    load.report("write-pressure", json!({
        "large_completed": rows.len(), "small_completed": small.len(),
        "admitted_large_bytes": bytes, "small_canonical_bytes": small[0].canonical_bytes().len(),
        "wait_us": waited.as_micros(), "large_transaction_hold_us": held_for.as_micros(),
        "connections_before": before, "connections_waiting": waiting,
        "sample_interval_ms": 25, "sampled_peak_rss_kib": peak
    }));
    Ok(())
}

async fn current_rss() -> anyhow::Result<u64> {
    testkit::rss_probe::sample_rss_kib(std::future::pending())
        .await?
        .context("RSS sampling cancelled")
}
