use crate::support::*;
use anyhow::{Context, Result};
use rss_examples::{recovery::deadline, sample_message::message};
use rss_transactional_messaging::outbox::OutboxSettlement;
use rss_transactional_messaging_recovery::*;
#[tokio::test]
async fn expired_redrive_cannot_publish_and_resolution_preserves_deadline() -> Result<()> {
    crate::fixture::run(scenario).await
}
async fn scenario(f: &crate::fixture::Fixture) -> anyhow::Result<()> {
    let runtime = runtime(f).await?;
    let bound = binding(1)?;
    let id = "expired";
    stage(&runtime, id, OutboxSettlement::DeadLetter).await?;
    let original = expire(f, id).await?;
    let msg = message(bound.tenant(), id)?;
    let target = Target::Outbox(msg.envelope().id().clone());
    let store = operator(f).await?;
    reject_expired(&store, target.clone()).await?;
    let resolve = request(
        target,
        OperationId::new(),
        2,
        Action::Resolve(Resolution::AcceptedGap),
    )
    .await?;
    assert_eq!(
        store
            .mutate(bound, &resolve, deadline()?)
            .await
            .into_result()?
            .outcome,
        Outcome::Resolved
    );
    let fact: (String, i64) = sqlx::query_as(
        "SELECT status,(extract(epoch FROM automatic_retry_deadline)*1e6)::bigint FROM
                 rss_transactional_messaging.outbox WHERE message_id=$1",
    )
    .bind(id)
    .fetch_one(&f.admin)
    .await?;
    assert_eq!(fact, ("resolved".into(), original));
    verify_unpublished(&runtime, id).await?;
    store.close().await;
    runtime.close().await;
    Ok(())
}

async fn expire(f: &crate::fixture::Fixture, id: &str) -> Result<i64> {
    let mut tx = admin_tx(f, 1).await?;
    let original: i64 = sqlx::query_scalar(
        "UPDATE rss_transactional_messaging.outbox SET
                 automatic_retry_deadline=clock_timestamp()-interval '1 second' WHERE message_id=$1
                 RETURNING (extract(epoch FROM automatic_retry_deadline)*1e6)::bigint",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(original)
}

async fn verify_unpublished(
    runtime: &std::sync::Arc<rss_transactional_messaging_postgres::PgRuntime>,
    id: &str,
) -> Result<()> {
    let bound = binding(1)?;
    let msg = message(bound.tenant(), id)?;
    let outbox = rss_transactional_messaging_postgres::PgOutboxWriter::new(
        runtime.clone(),
        msg.envelope().metadata().domain().clone(),
    );
    let published = runtime
        .local_tx(bound, deadline()?, move |tx| {
            Box::pin(async move {
                outbox
                    .is_published(
                        tx,
                        msg.envelope().metadata().domain(),
                        msg.envelope().id(),
                        msg.fingerprint(),
                    )
                    .await
            })
        })
        .await
        .into_result()?;
    assert!(!published);
    Ok(())
}

async fn reject_expired(
    store: &rss_transactional_messaging_postgres::PgRecoveryStore<
        rss_examples::ephemeral::EphemeralKey,
    >,
    target: Target,
) -> Result<()> {
    let bound = binding(1)?;
    let expired = request(target, OperationId::new(), 2, Action::Redrive).await?;
    assert_eq!(
        store
            .mutate(bound, &expired, deadline()?)
            .await
            .into_result()
            .err()
            .context("operation unexpectedly committed")?
            .error(),
        &Error::Expired
    );
    assert!(store.receipt(bound, &expired, deadline()?).await?.is_none());
    Ok(())
}
