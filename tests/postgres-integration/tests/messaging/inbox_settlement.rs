use crate::{
    db::*,
    effect::{self, Bound, Write},
};
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::{
    error::MessagingErrorKind, inbox::*, message::SubscriptionIdentity,
    observability::TransactionalMessagingTransactionStatus as Status, policy::LeaseRenewalPolicy,
    transaction::*,
};
use rss_transactional_messaging_postgres::*;
use std::time::Duration;

#[tokio::test]
async fn stale_claim_cannot_finish_replacement_and_unknown_is_deduplicated() -> Result<()> {
    run(Encoding::Utf8, scenario).await
}

#[allow(
    clippy::cognitive_complexity,
    reason = "The stale token, replacement receipt and redelivery must use the same admitted message."
)]
async fn scenario(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    let runtime = db.runtime(bound).await?;
    effect::table(&db.owner).await?;
    let inbox = PgInboxStore::new(
        runtime.clone(),
        LeaseRenewalPolicy::from_ttl(Duration::from_secs(10))?,
    )?;
    let consumer =
        PgConsumerTx::receipt_only(runtime.clone(), Write(TerminalDisposition::Succeeded));
    let m = message("redelivery", TENANT, None)?;
    let meta = m.metadata();
    let subscription = SubscriptionIdentity::new(
        meta.domain().clone(),
        meta.route().clone(),
        meta.contract().clone(),
    );
    let verified = verify_ingress(
        &Bound(bound),
        ConsumerGroup::parse("inbox")?,
        &subscription,
        &m,
    )
    .map_err(|_| anyhow::anyhow!("valid fixture ingress rejected"))?;
    let acquire = async || -> Result<_> {
        Ok(inbox
            .claim(
                inbox
                    .reserve_claim(bound, verified.identity(), deadline()?)?
                    .acquire()
                    .await?,
            )
            .await?)
    };
    let IdempotencyDisposition::Acquired(old) = acquire().await? else {
        anyhow::bail!("missing initial claim")
    };
    sqlx::query("UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id='redelivery'").execute(&db.owner).await?;
    let IdempotencyDisposition::Acquired(new) = acquire().await? else {
        anyhow::bail!("missing replacement")
    };
    assert_eq!(inbox.extend(&old, deadline()?).await?, LeaseStatus::Lost);
    assert_eq!(
        consumer
            .execute(&old, &m, verified.receipt_intent(), deadline()?)
            .await
            .status(),
        Status::Fenced
    );
    assert_eq!(
        inbox
            .release(old, deadline()?)
            .await
            .err()
            .context("stale release succeeded")?
            .kind(),
        MessagingErrorKind::OwnershipLost
    );
    runtime.inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    assert_eq!(
        consumer
            .execute(&new, &m, verified.receipt_intent(), deadline()?)
            .await
            .status(),
        Status::CommitUnknown
    );
    let IdempotencyDisposition::Terminal(receipt) = acquire().await? else {
        anyhow::bail!("durable duplicate missing")
    };
    assert_eq!(
        verified
            .validate_terminal(receipt)
            .map_err(|_| anyhow::anyhow!("receipt mismatch"))?
            .disposition(),
        TerminalDisposition::Succeeded
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.effects WHERE id='redelivery'")
            .fetch_one(&db.owner)
            .await?;
    assert_eq!(count, 1);
    runtime.close().await;
    Ok(())
}
