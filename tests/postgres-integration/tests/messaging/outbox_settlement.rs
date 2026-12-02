use crate::db::*;
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::{
    fence::ExecutionBinding, message::MessagingDomain, outbox::*, policy::OperationDeadline,
};
use rss_transactional_messaging_postgres::*;
use std::{num::NonZeroUsize, time::Duration};

async fn claim(store: &PgOutboxStore<()>, bound: ExecutionBinding) -> Result<PgOutboxClaim> {
    store
        .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
        .await
        .into_result()?
        .into_iter()
        .next()
        .context("missing claim")
}

#[tokio::test]
async fn only_original_durable_attempt_confirms_unknown_settlement() -> Result<()> {
    run(
        Encoding::Utf8,
        only_original_durable_attempt_confirms_unknown_settlement_on,
    )
    .await
}

async fn only_original_durable_attempt_confirms_unknown_settlement_on(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    let runtime = db.runtime(bound).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("orders")?,
        budget()?,
    )?;
    for (id, fault, expected) in [
        (
            "durable",
            PgTransactionFault::CommitUnknownAfterAck,
            Some(OutboxDisposition::Published),
        ),
        ("uncommitted", PgTransactionFault::CommitPending, None),
    ] {
        seed(db, id, None, bound).await?;
        let source = claim(&store, bound).await?;
        let original = store.settlement_recovery(&source, OutboxDisposition::Published);
        runtime.inject_next_transaction_fault(fault);
        let outcome = store
            .settle(
                source,
                OutboxSettlement::Published(()),
                OperationDeadline::from_remaining(Duration::from_secs(1)),
            )
            .await;
        assert!(
            outcome.fold(
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| true,
                |_| false
            ),
            "missing CommitUnknown for {id}"
        );
        assert_eq!(
            store
                .resolve_settlement(&original, deadline()?)
                .await
                .into_result()?,
            expected
        );
        if expected.is_none() {
            sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id=$1").bind(id).execute(&db.owner).await?;
            let replacement = claim(&store, bound).await?;
            store
                .settle(replacement, OutboxSettlement::Published(()), deadline()?)
                .await
                .into_result()?;
            assert_eq!(
                store
                    .resolve_settlement(&original, deadline()?)
                    .await
                    .into_result()?,
                None
            );
        }
    }
    runtime.close().await;
    Ok(())
}

#[tokio::test]
async fn replaced_claim_cannot_renew_or_settle_and_deadline_stays_frozen() -> Result<()> {
    run(
        Encoding::Utf8,
        replaced_claim_cannot_renew_or_settle_and_deadline_stays_frozen_on,
    )
    .await
}

async fn replaced_claim_cannot_renew_or_settle_and_deadline_stays_frozen_on(db: &Db) -> Result<()> {
    let first = binding(1)?;
    seed(db, "takeover", None, first).await?;
    let runtime = db.runtime(first).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("orders")?,
        budget()?,
    )?;
    let original = claim(&store, first).await?;
    let read_deadline = || {
        sqlx::query_scalar::<_,i64>("SELECT (extract(epoch FROM automatic_retry_deadline)*1000000)::bigint FROM rss_transactional_messaging.outbox WHERE message_id='takeover'").fetch_one(&db.worker)
    };
    let frozen = read_deadline().await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id='takeover'").execute(&db.owner).await?;
    let replacement = claim(&store, first).await?;
    assert!(matches!(
        store.extend(&original, deadline()?).await?,
        OutboxLeaseStatus::Lost
    ));
    assert!(
        store
            .settle(original, OutboxSettlement::Published(()), deadline()?)
            .await
            .into_result()
            .is_err()
    );
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid",
    )
    .bind(TENANT)
    .execute(&db.owner)
    .await?;
    let current = claim(&store, binding(2)?).await?;
    assert_eq!(
        PgOutboxStore::<()>::message(&current).message_id().as_str(),
        "takeover"
    );
    assert!(
        store
            .settle(replacement, OutboxSettlement::Published(()), deadline()?)
            .await
            .into_result()
            .is_err()
    );
    store
        .settle(current, OutboxSettlement::Published(()), deadline()?)
        .await
        .into_result()?;
    assert_eq!(read_deadline().await?, frozen);
    runtime.close().await;
    Ok(())
}
