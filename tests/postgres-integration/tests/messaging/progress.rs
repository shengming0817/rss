use crate::db::*;
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::{
    message::MessagingDomain,
    outbox::{OutboxRelayStore, OutboxScanProgress, OutboxSettlement},
};
use rss_transactional_messaging_postgres::{PgOutboxScanBudget, PgOutboxStore};
use std::num::NonZeroUsize;

#[tokio::test]
async fn cold_key_progresses_across_locked_window_then_hot_head_resumes() -> Result<()> {
    run(
        Encoding::Utf8,
        cold_key_progresses_across_locked_window_then_hot_head_resumes_on,
    )
    .await
}

async fn cold_key_progresses_across_locked_window_then_hot_head_resumes_on(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    for (id, key) in [("hot-head", "hot"), ("hot-tail", "hot"), ("cold", "cold")] {
        seed(db, id, Some(key), bound).await?;
    }
    let runtime = db.runtime(bound).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("orders")?,
        budget()?,
    )?
    .with_scan_budget(PgOutboxScanBudget::new(1)?);
    let mut held = db.owner.begin().await?;
    sqlx::query(
        "SELECT seq FROM rss_transactional_messaging.outbox WHERE message_id='hot-head' FOR UPDATE",
    )
    .fetch_one(&mut *held)
    .await?;
    let mut lock = Some(held);
    for expected in ["cold", "hot-head", "hot-tail"] {
        let mut found = None;
        for _ in 0..8 {
            let batch = store
                .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
                .await
                .into_result()?;
            if batch.is_empty() {
                assert_ne!(
                    batch.scan_progress(),
                    OutboxScanProgress::Complete,
                    "unsettled eligible work was lost"
                );
            } else {
                found = batch.into_iter().next();
                break;
            }
        }
        let claim = found.context("eligible head starved")?;
        assert_eq!(
            PgOutboxStore::<()>::message(&claim).message_id().as_str(),
            expected
        );
        store
            .settle(claim, OutboxSettlement::Published(()), deadline()?)
            .await
            .into_result()?;
        if expected == "cold" {
            lock.take().context("missing held head")?.rollback().await?;
        }
    }
    let final_batch = store
        .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
        .await
        .into_result()?;
    assert!(final_batch.is_empty());
    let published: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_transactional_messaging.outbox WHERE status='published'",
    )
    .fetch_one(&db.worker)
    .await?;
    assert_eq!(published, 3);
    runtime.close().await;
    Ok(())
}
