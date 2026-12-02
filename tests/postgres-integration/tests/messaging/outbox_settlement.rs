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
    run(Encoding::Utf8, uncertain_settlement).await
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each ambiguous commit beside its matching and replacement readbacks."
)]
async fn uncertain_settlement(db: &Db) -> Result<()> {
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
    run(Encoding::Utf8, replace_claim).await
}

#[allow(
    clippy::cognitive_complexity,
    reason = "The deadline and both displaced ownership tokens belong to one takeover."
)]
async fn replace_claim(db: &Db) -> Result<()> {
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
    let ownership = || {
        sqlx::query_as::<_,(String,String,i64)>("SELECT status,lease_token::text,claim_epoch FROM rss_transactional_messaging.outbox WHERE message_id='takeover'").fetch_one(&db.owner)
    };
    let replacement_row = ownership().await?;
    let stale = store
        .settle(original, OutboxSettlement::Published(()), deadline()?)
        .await
        .into_result()
        .err()
        .context("old token settled")?;
    assert_eq!(
        stale.error().kind(),
        rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost
    );
    assert_eq!(ownership().await?, replacement_row);
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid",
    )
    .bind(TENANT)
    .execute(&db.owner)
    .await?;
    let before = ownership().await?;
    let rejected = store
        .settle(replacement, OutboxSettlement::Published(()), deadline()?)
        .await;
    assert_eq!(
        rejected
            .into_result()
            .err()
            .context("old epoch settled")?
            .error()
            .kind(),
        rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost
    );
    assert_eq!(before, ownership().await?);
    publish_current(&store).await?;
    assert_eq!(read_deadline().await?, frozen);
    runtime.close().await;
    Ok(())
}

#[tokio::test]
async fn uncertain_claim_retains_original_identity_until_reclaim() -> Result<()> {
    run(Encoding::Utf8, uncertain_claim).await
}

async fn uncertain_claim(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    let runtime = db.runtime(bound).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("orders")?,
        budget()?,
    )?;
    let id = "claim-unknown";
    seed(db, id, None, bound).await?;
    runtime.inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    let original = store
        .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
        .await
        .fold(|_| None, |_| None, |_| None, |_| None, Some, |_| None)
        .context("expected unknown claim")?;
    let [attempt] = original.messages() else {
        anyhow::bail!("missing unique original identity")
    };
    assert_eq!(attempt.binding, bound);
    assert_eq!(attempt.id.as_str(), id);
    assert_eq!(
        attempt.fingerprint,
        rss_transactional_messaging::message::MessageFingerprint::of(&message(id, TENANT, None)?)
    );
    assert!(
        store
            .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
            .await
            .into_result()?
            .is_empty()
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id=$1").bind(id).execute(&db.owner).await?;
    let fresh = claim(&store, bound).await?;
    assert_eq!(
        PgOutboxStore::<()>::message(&fresh).message_id().as_str(),
        id
    );
    runtime.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_settlement_survives_allocator_contention() -> Result<()> {
    run(Encoding::Utf8, allocator_contention).await
}
async fn allocator_contention(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    for id in ["head", "successor"] {
        seed(db, id, Some("queue"), bound).await?;
    }
    let runtime = db.runtime(bound).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("orders")?,
        budget()?,
    )?;
    let head = claim(&store, bound).await?;
    assert_eq!(
        PgOutboxStore::<()>::message(&head).message_id().as_str(),
        "head"
    );
    let original = store.settlement_recovery(&head, OutboxDisposition::Published);
    // Sequence changes are visible even after a contended settlement rolls back.
    sqlx::raw_sql("CREATE SEQUENCE public.settle_seen;
        CREATE FUNCTION public.observe_settle() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS
        $$ BEGIN PERFORM nextval('public.settle_seen'); RETURN NEW; END $$;
        CREATE TRIGGER observe_settle BEFORE UPDATE OF status ON rss_transactional_messaging.outbox
        FOR EACH ROW WHEN (NEW.status='published') EXECUTE FUNCTION public.observe_settle()").execute(&db.owner).await?;
    let mut holder = db.owner.begin().await?;
    sqlx::query("SELECT 1 FROM rss_transactional_messaging.outbox_partitions WHERE partition_key='queue' FOR UPDATE").fetch_one(&mut *holder).await?;
    let release = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            // A second UPDATE attempt proves the first encountered the held allocator.
            while !sqlx::query_scalar::<_, bool>("SELECT last_value >= 2 FROM public.settle_seen")
                .fetch_one(&db.owner)
                .await?
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            anyhow::Ok(())
        })
        .await
        .context("settlement did not retry while the allocator was held")??;
        assert!(
            store
                .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
                .await
                .into_result()?
                .is_empty()
        );
        holder.commit().await?;
        anyhow::Ok(())
    };
    let (settled, released) = tokio::join!(
        store.settle(head, OutboxSettlement::Published(()), deadline()?),
        release
    );
    released?;
    settled.into_result()?;
    assert_eq!(
        store
            .resolve_settlement(&original, deadline()?)
            .await
            .into_result()?,
        Some(OutboxDisposition::Published)
    );
    let next = claim(&store, bound).await?;
    assert_eq!(
        PgOutboxStore::<()>::message(&next).message_id().as_str(),
        "successor"
    );
    runtime.close().await;
    Ok(())
}

async fn publish_current(store: &PgOutboxStore<()>) -> Result<()> {
    let current = claim(store, binding(2)?).await?;
    assert_eq!(
        PgOutboxStore::<()>::message(&current).message_id().as_str(),
        "takeover"
    );
    store
        .settle(current, OutboxSettlement::Published(()), deadline()?)
        .await
        .into_result()?;
    Ok(())
}
