//! Run two domains and unknown-commit recovery on one consumer login and runtime.
use futures::StreamExt as _;
use rss_examples::{
    ephemeral::EphemeralKey,
    pg,
    recovery::{Timer, binding, config, deadline},
};
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    inbox::ConsumerGroup,
    message::{MessageEnvelope, MessagingDomain},
    observability::TransactionalMessagingTransactionStatus as Status,
    policy::*,
    transaction::*,
};
use rss_transactional_messaging_postgres::*;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

struct Validator(ExecutionBinding);
impl IngressValidator<Vec<u8>> for Validator {
    fn validate(
        &self,
        input: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        Ok(input.verified(self.0))
    }
}

struct Effect;
impl PgConsumerEffect<Vec<u8>> for Effect {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        let mut id = message.id().as_str();
        tx.with_connection_context(&mut id, |id, conn| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.effect_a VALUES($1)")
                    .bind(*id)
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        Ok(TerminalDisposition::Succeeded)
    }
}

#[cfg(not(test))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[derive(serde::Deserialize)]
    struct Input {
        #[serde(flatten)]
        pg: pg::Input,
        #[serde(default)]
        install: bool,
    }
    let Input { pg: input, install } = pg::read()?;
    run(input, install).await
}

pub async fn run(input: pg::Input, install: bool) -> anyhow::Result<()> {
    if install {
        let pool = input.pool().await?;
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(MIGRATION_SQL).execute(&mut *tx).await?;
        grant_consumer(&mut tx, "projection_worker").await?;
        tx.commit().await?;
        return Ok(());
    }
    let binding = binding(&input)?;
    let runtime = Arc::new(PgRuntime::connect(config(&input)?, Timer, binding.storage()).await?);
    let ttl = Duration::from_secs(8);
    let budget = DeliveryBudget::new(ttl, ttl / 8, ttl / 8, ttl / 8)?;
    let projection = async |domain: &str, group: &str| {
        let key = Arc::new(EphemeralKey::from_bytes(&[1; 32], "candidate")?);
        let capture = PgRecoveryCapture::new(runtime.clone(), key, deadline()?).await?;
        Ok::<_, anyhow::Error>(PgLocalProjection::new(
            capture,
            ConsumerGroup::parse(group)?,
            MessagingDomain::parse(domain)?,
            Effect,
            budget,
            LeaseRenewalPolicy::from_ttl(ttl)?,
        )?)
    };
    let orders = projection("orders", "projection").await?;
    let billing = projection("billing", "billing-projection").await?;
    let validator = Validator(binding);
    for (worker, id, expected) in [
        (&orders, "candidate-success", Status::Committed),
        (&billing, "candidate-unknown", Status::CommitUnknown),
    ] {
        if expected == Status::CommitUnknown {
            worker.inject_next_projection_fault(
                PgTransactionFault::CommitUnknownAfterAck,
                std::future::ready(()),
            )?;
        }
        let stream = worker
            .project_batch(binding, &validator, NonZeroUsize::MIN, deadline()?, ttl)
            .await?;
        tokio::pin!(stream);
        let item = stream
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("missing candidate source"))?;
        anyhow::ensure!(item.message_id().as_str() == id);
        let PgProjectionOutcome::Attempt(attempt) = item.into_outcome()? else {
            anyhow::bail!("no transaction attempt")
        };
        let (outcome, pending, cleanup) = attempt.into_parts();
        anyhow::ensure!(cleanup.is_none(), "unexpected projection cleanup failure");
        anyhow::ensure!(outcome.status() == expected);
        if expected == Status::CommitUnknown {
            anyhow::ensure!(
                worker
                    .resolve(&pending, deadline()?)
                    .await?
                    .map(|r| r.disposition())
                    == Some(TerminalDisposition::Succeeded)
            );
        }
    }
    runtime.close().await;
    Ok(())
}
