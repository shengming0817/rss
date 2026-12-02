/* rss-ci
[[risk_group]]
id = "pg.projection.atomic"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "atomic"
test_inputs = ["tests/messaging/atomic.rs"]
inputs = ["src/grants-consumer.sql"]

[[risk_group]]
id = "pg.projection.original"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "original"
test_inputs = ["tests/messaging/original.rs"]
inputs = ["src/grants-consumer.sql"]
*/
#[path = "messaging/atomic.rs"]
mod atomic;
#[path = "messaging/db.rs"]
pub mod db;
#[path = "messaging/effect.rs"]
mod effect;
#[path = "messaging/original.rs"]
mod original;
use anyhow::{Context, Result};
use futures::StreamExt;
use rss_examples::{ephemeral::EphemeralKey, recovery::deadline};
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    inbox::ConsumerGroup,
    message::MessagingDomain,
    policy::{DeliveryBudget, LeaseRenewalPolicy},
};
use rss_transactional_messaging_postgres::*;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

async fn projection<H: PgConsumerEffect<Vec<u8>>>(
    db: &db::Db,
    binding: ExecutionBinding,
    effect: H,
) -> Result<PgLocalProjection<H, EphemeralKey>> {
    sqlx::raw_sql(
        "GRANT SELECT,INSERT ON rss_transactional_messaging.consumer_dead_letter TO r5_consumer",
    )
    .execute(&db.owner)
    .await?;
    let key = Arc::new(EphemeralKey::from_bytes(&[1; 32], "projection")?);
    let capture = PgRecoveryCapture::new(db.runtime(binding).await?, key, deadline()?).await?;
    let ttl = Duration::from_secs(3);
    Ok(PgLocalProjection::new(
        capture,
        ConsumerGroup::parse("local")?,
        MessagingDomain::parse("orders")?,
        effect,
        DeliveryBudget::new(ttl, ttl / 8, ttl / 8, ttl / 8)?,
        LeaseRenewalPolicy::from_ttl(ttl)?,
    )?)
}

async fn one<H: PgConsumerEffect<Vec<u8>>>(
    p: &PgLocalProjection<H, EphemeralKey>,
    binding: ExecutionBinding,
) -> Result<(String, PgProjectionAttempt)> {
    one_with_budget(p, binding, Duration::from_secs(15)).await
}

async fn one_with_budget<H: PgConsumerEffect<Vec<u8>>>(
    p: &PgLocalProjection<H, EphemeralKey>,
    binding: ExecutionBinding,
    budget: Duration,
) -> Result<(String, PgProjectionAttempt)> {
    let validator = effect::Bound(binding);
    let stream = p
        .project_batch(binding, &validator, NonZeroUsize::MIN, deadline()?, budget)
        .await?;
    tokio::pin!(stream);
    let item = stream.next().await.context("missing projected source")?;
    let id = item.message_id().as_str().to_owned();
    let PgProjectionOutcome::Attempt(attempt) = item.into_outcome()? else {
        anyhow::bail!("source did not enter effect transaction")
    };
    Ok((id, *attempt))
}
