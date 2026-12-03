use crate::fixture::{Fixture, TENANT};
use anyhow::{Context, Result};
use rss_examples::{
    ephemeral::EphemeralKey,
    recovery::{Timer, deadline},
    sample_message::message,
};
use rss_request_context::{Deadline, TenantId};
use rss_transactional_messaging::{
    fence::{Epoch, ExecutionBinding},
    message::MessagingDomain,
    outbox::*,
    policy::{DeliveryBudget, OperationDeadline},
};
use rss_transactional_messaging_postgres::*;
use rss_transactional_messaging_recovery::*;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

pub fn binding(epoch: i64) -> Result<ExecutionBinding> {
    Ok(ExecutionBinding::new(
        crate::fence_fixture::storage(),
        TenantId::parse(TENANT)?,
        Epoch::new(epoch)?,
    ))
}
pub struct Allow;
impl Authorizer for Allow {
    async fn authorize(
        &self,
        c: Challenge<'_>,
        _: OperationDeadline,
    ) -> Result<Authorization, Error> {
        Ok(c.authorized())
    }
}
pub fn cutoff() -> Result<Deadline> {
    Ok(Deadline::from_timeout(&Timer, Duration::from_secs(15))?)
}
pub async fn operator(f: &Fixture) -> Result<PgRecoveryStore<EphemeralKey>> {
    let input = f.typed("recovery_operator")?;
    Ok(PgRecoveryStore::connect(
        f.config("recovery_operator")?,
        Timer,
        binding(1)?.storage(),
        Arc::new(EphemeralKey::from_bytes(&input.hot_key, "example-hot")?),
    )
    .await?)
}
pub async fn request(
    target: Target,
    op: OperationId,
    version: i64,
    action: Action,
) -> Result<AuthorizedMutation> {
    Ok(authorize_mutation(
        &Allow,
        Mutation::new(
            binding(1)?.tenant(),
            op,
            target,
            Version::new(version)?,
            action,
        )?,
        &Timer,
        cutoff()?,
    )
    .await?)
}
pub async fn runtime(f: &Fixture) -> Result<Arc<PgRuntime>> {
    Ok(Arc::new(
        PgRuntime::connect(f.config("recovery_runtime")?, Timer, binding(1)?.storage()).await?,
    ))
}
pub fn relay(runtime: Arc<PgRuntime>) -> Result<PgOutboxStore<()>> {
    let budget = DeliveryBudget::new(
        Duration::from_secs(30),
        Duration::from_secs(3),
        Duration::from_secs(2),
        Duration::from_secs(1),
    )?;
    Ok(PgOutboxStore::new(
        runtime,
        MessagingDomain::parse("writer-example")?,
        budget,
    )?)
}
pub async fn claim(store: &PgOutboxStore<()>, bound: ExecutionBinding) -> Result<PgOutboxClaim> {
    store
        .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
        .await
        .into_result()?
        .into_iter()
        .next()
        .context("missing expected claim")
}
pub async fn stage(
    runtime: &Arc<PgRuntime>,
    id: &str,
    settlement: OutboxSettlement<()>,
) -> Result<()> {
    let bound = binding(1)?;
    let pending = message(bound.tenant(), id)?;
    let writer = PgOutboxWriter::new(
        runtime.clone(),
        pending.envelope().metadata().domain().clone(),
    );
    runtime
        .local_tx(bound, deadline()?, move |tx| {
            Box::pin(async move {
                tx.prepare_outbox_partitions(&[]).await?;
                writer.append(tx, pending).await?;
                Ok(())
            })
        })
        .await
        .into_result()?;
    let store = relay(runtime.clone())?;
    let claimed = claim(&store, bound).await?;
    assert_eq!(
        PgOutboxStore::<()>::message(&claimed)
            .envelope()
            .id()
            .as_str(),
        id
    );
    store
        .settle(claimed, settlement, deadline()?)
        .await
        .into_result()?;
    Ok(())
}
pub async fn admin_tx(f: &Fixture, epoch: i64) -> Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = f.admin.begin().await?;
    sqlx::query(
        "SELECT set_config('rss.tenant_id',$1,true), set_config('rss.execution_epoch',$2,true),
                 set_config('rss.storage_target',repeat('01',16),true),
                 set_config('rss.storage_lineage',repeat('02',16),true)",
    )
    .bind(TENANT)
    .bind(epoch.to_string())
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}
