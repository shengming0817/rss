use super::*;
use crate::pg_clock::TestClock;
use rss_audit_postgres::{PgAudit, WriteBudget};
use rss_request_context::{Clock, TenantId};
use std::future::{Future, poll_fn};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

#[tokio::test]
#[ignore = "requires a comparison revision, explicit load and actual configuration"]
async fn waiter_capacity_and_pool_occupancy() -> anyhow::Result<()> {
    pg::prove(&[support::AUDIT, support::LEDGER], run).await
}

async fn run(db: &pg::Database) -> anyhow::Result<()> {
    let load = Workload::read(db).await?;
    let mut peak = current_rss().await?;
    let mut samples = 1;
    let writers = exercise(db, &load);
    let sampling = async {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(25));
        loop {
            tick.tick().await;
            match current_rss().await {
                Ok(rss) => {
                    peak = peak.max(rss);
                    samples += 1;
                }
                Err(error) => break error,
            }
        }
    };
    let mut result = tokio::select! {
        result = writers => result?,
        error = sampling => return Err(error),
    };
    peak = peak.max(current_rss().await?);
    result["sampled_peak_rss_kib"] = peak.into();
    result["rss_samples_including_before_and_after"] = (samples + 1).into();
    result["sample_interval_ms"] = 25.into();
    load.report("write-pressure", result);
    Ok(())
}

fn dimensions(id: &str, payload_bytes: usize) -> anyhow::Result<usize> {
    let event = support::event(
        TenantId::parse(pg::TENANT)?,
        "message",
        id,
        vec![b'x'; payload_bytes],
    )?;
    Ok(rss_audit_core::canonical_len(&event)?)
}

async fn exercise(db: &pg::Database, load: &Workload) -> anyhow::Result<Value> {
    let bytes = (0..load.rows).try_fold(0, |total, i| {
        anyhow::Ok(total + dimensions(&format!("row-{i}"), load.bytes)?)
    })?;
    ensure!(
        support::budget()?.supports_batch(load.rows, bytes),
        "canonical workload exceeds batch capacity"
    );
    let small_bytes = dimensions("s", 1)?;
    let limit = u32::try_from(bytes.max(small_bytes))?;
    let capacity = WriteBudget::new(load.rows, limit, limit)?;
    let cancel = CancellationToken::new();
    let c = support::control(&cancel)?;
    let store = PgAudit::new(db.writer.clone(), load.integrity()?, capacity.clone(), &c).await?;
    let (holding, held) = oneshot::channel();
    let (queued, blocked) = oneshot::channel();
    let occupancy = || db.writer.size() as usize - db.writer.num_idle();

    let large = async {
        let permit = capacity.reserve(load.rows, bytes, &c).await?;
        let rows = load.records()?;
        let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
        let entered = TestClock.now();
        holding
            .send(occupancy())
            .map_err(|_| anyhow::anyhow!("small writer exited"))?;
        let waiting = blocked.await?;
        let staged = store
            .append_batch_in_transaction(&mut tx, permit.bind(&rows)?, &c)
            .await?;
        ensure!(
            staged.len() == load.rows && staged.iter().all(|row| row.inserted()),
            "large batch was not fully staged"
        );
        tx.commit().await?;
        anyhow::Ok((TestClock.now().saturating_duration_since(entered), waiting))
    };
    let small = async {
        let before = held.await?;
        let start = TestClock.now();
        let reserve = capacity.reserve(1, small_bytes, &c);
        tokio::pin!(reserve);
        let mut signal = Some(queued);
        let permit = poll_fn(|cx| {
            let status = reserve.as_mut().poll(cx);
            if status.is_pending()
                && let Some(signal) = signal.take()
            {
                let _ = signal.send(occupancy());
            }
            status
        })
        .await?;
        let waited = TestClock.now().saturating_duration_since(start);
        let rows = [support::record(pg::TENANT, "s", b"x")?];
        let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
        let staged = store
            .append_batch_in_transaction(&mut tx, permit.bind(&rows)?, &c)
            .await?;
        ensure!(
            staged.len() == 1 && staged[0].inserted(),
            "small writer did not stage its record"
        );
        tx.commit().await?;
        anyhow::Ok((waited, before))
    };
    let ((hold, waiting), (wait, before)) = tokio::try_join!(large, small)?;
    ensure!(
        waiting == before,
        "queued writer occupied another connection"
    );
    Ok(json!({
        "large_completed": load.rows, "small_completed": 1,
        "admitted_large_bytes": bytes, "small_canonical_bytes": small_bytes,
        "wait_us": wait.as_micros(), "large_transaction_hold_us": hold.as_micros(),
        "connections_before": before, "connections_waiting": waiting
    }))
}

async fn current_rss() -> anyhow::Result<u64> {
    testkit::rss_probe::sample_rss_kib(std::future::pending())
        .await?
        .context("RSS sampling cancelled")
}
