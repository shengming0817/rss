//! Exact DR settlement attempts, including identical terminal facts from different operations.
use super::*;
use rss_transactional_messaging::message::*;
use std::num::NonZeroUsize;

// The preceding restore scenario installs this independently selected lineage and resets epoch 1.
fn binding(epoch: i64) -> anyhow::Result<ExecutionBinding> {
    Ok(ExecutionBinding::new(
        StorageIdentity::new([1; 16], [3; 16])?,
        tenant(),
        Epoch::new(epoch)?,
    ))
}
async fn fixture_tx(
    owner: &sqlx::PgPool,
    epoch: i64,
) -> anyhow::Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = owner.begin().await?;
    sqlx::query("SELECT set_config('rss.execution_epoch',$1,true),set_config('rss.storage_lineage',repeat('03',16),true)")
        .bind(epoch.to_string()).execute(&mut *tx).await?;
    Ok(tx)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    PublishedTakeover,
    DeadLetterTakeover,
    ExpiredDeadLetter,
    ExpiredRetry,
    ExpiredScan,
}
impl Case {
    fn disposition(self) -> OutboxDisposition {
        if self == Self::PublishedTakeover {
            OutboxDisposition::Published
        } else {
            OutboxDisposition::DeadLetter
        }
    }
    fn settlement(self) -> OutboxSettlement<()> {
        match self {
            Self::PublishedTakeover => OutboxSettlement::Published(()),
            Self::ExpiredRetry => OutboxSettlement::Retry,
            _ => OutboxSettlement::DeadLetter,
        }
    }
}

async fn claim(store: &PgOutboxStore<()>, epoch: i64) -> anyhow::Result<PgOutboxClaim> {
    store
        .claim_partition_heads(binding(epoch)?, NonZeroUsize::MIN, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("expected DR attempt claim"))
}

pub(super) async fn run(
    owner: &sqlx::PgPool,
    config: &PgConfig,
    operator: &PgConfig,
) -> anyhow::Result<()> {
    let runtime =
        Arc::new(PgRuntime::connect(config.clone(), Timer::new(), binding(1)?.storage()).await?);
    let domain = MessagingDomain::parse("attempt-evidence")?;
    let outbox = Arc::new(PgOutboxStore::<()>::new(
        runtime.clone(),
        domain.clone(),
        budget()?,
    )?);
    let dr = PgDrStore::connect(operator.clone(), Timer::new(), binding(1)?.storage()).await?;
    let mut epoch: i64 = sqlx::query_scalar(
        "SELECT epoch FROM rss_transactional_messaging.tenant_epoch WHERE tenant_id=$1::uuid",
    )
    .bind(tenant().to_string())
    .fetch_one(owner)
    .await?;
    for case in [
        Case::PublishedTakeover,
        Case::DeadLetterTakeover,
        Case::ExpiredDeadLetter,
        Case::ExpiredRetry,
        Case::ExpiredScan,
    ] {
        let source = message(&format!("attempt-{case:?}"));
        let m = source.metadata();
        let source = MessageEnvelope::new(
            source.id().clone(),
            MessageMetadata::new(
                AuthoredMessageMetadata::new(
                    tenant(),
                    m.occurred_at(),
                    domain.clone(),
                    m.route().clone(),
                    m.contract().clone(),
                ),
                MessageMetadataExtensions::default(),
            ),
            source.payload().clone(),
        );
        let identity = source.id().clone();
        let fingerprint = MessageFingerprint::of(&source);
        let writer = outbox.clone();
        runtime
            .local_tx(binding(epoch)?, deadline(), move |tx| {
                Box::pin(async move {
                    writer
                        .append(tx, PendingMessage::new(source))
                        .await
                        .map_err(PgError::from)
                })
            })
            .await
            .into_result()?;
        outbox
            .settle(
                claim(&outbox, epoch).await?,
                OutboxSettlement::Published(()),
                deadline(),
            )
            .await
            .into_result()?;
        let timer = Timer::new();
        let plan = authorize_dr(
            &Allow,
            Plan::new(
                tenant(),
                OperationId::new(),
                binding(epoch)?.storage(),
                Epoch::new(epoch)?,
                RestoreEvidence::new([3; 32], [4; 32])?,
                vec![Member::Outbox {
                    message: identity.clone(),
                    fingerprint,
                    version: Version::new(1)?,
                }],
            )?,
            &timer,
            timer.cutoff(),
        )
        .await?;
        committed(dr.apply(&plan, deadline()).await)?;
        epoch += 1;
        scenario(owner, &runtime, &outbox, epoch, &identity, case).await?;
    }
    dr.close().await;
    runtime.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Compare exact claim attempts and expiry causes in one isolated DR transition."
)]
async fn scenario(
    owner: &sqlx::PgPool,
    runtime: &PgRuntime,
    outbox: &PgOutboxStore<()>,
    epoch: i64,
    id: &MessageId,
    case: Case,
) -> anyhow::Result<()> {
    let original = claim(outbox, epoch).await?;
    let old_recovery = outbox.settlement_recovery(&original, case.disposition());
    assert!(
        !delivery_goal(runtime, outbox, old_recovery.message()).await?,
        "ordinary publication cannot confirm an unfinished DR delivery"
    );
    if matches!(case, Case::PublishedTakeover | Case::DeadLetterTakeover) {
        expire_claim(owner, epoch, id).await?;
        let replacement = claim(outbox, epoch).await?;
        let recovery = outbox.settlement_recovery(&replacement, case.disposition());
        assert!(
            outbox
                .settle(original, case.settlement(), deadline())
                .await
                .fold(
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| true
                )
        );
        outbox
            .settle(replacement, case.settlement(), deadline())
            .await
            .into_result()?;
        assert_eq!(
            outbox
                .resolve_settlement(&recovery, deadline())
                .await
                .into_result()?,
            Some(case.disposition())
        );
        assert_eq!(
            outbox
                .resolve_settlement(&old_recovery, deadline())
                .await
                .into_result()?,
            None
        );
        assert_eq!(
            delivery_goal(runtime, outbox, old_recovery.message()).await?,
            case == Case::PublishedTakeover
        );
    } else {
        let mut tx = fixture_tx(owner, epoch).await?;
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp() WHERE domain='attempt-evidence'").execute(&mut *tx).await?;
        tx.commit().await?;
        if case == Case::ExpiredScan {
            expire_claim(owner, epoch, id).await?;
            assert!(
                outbox
                    .claim_partition_heads(binding(epoch)?, NonZeroUsize::MIN, deadline())
                    .await
                    .into_result()?
                    .is_empty()
            );
        } else {
            runtime.inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
            assert!(
                outbox
                    .settle(original, case.settlement(), deadline())
                    .await
                    .fold(
                        |_| false,
                        |_| false,
                        |_| false,
                        |_| false,
                        |_| true,
                        |_| false
                    )
            );
        }
        assert_eq!(
            outbox
                .resolve_settlement(&old_recovery, deadline())
                .await
                .into_result()?,
            (case == Case::ExpiredDeadLetter).then_some(OutboxDisposition::DeadLetter)
        );
        let reason: String = sqlx::query_scalar(
            "SELECT block_reason FROM rss_transactional_messaging.dr_members WHERE message_id=$1",
        )
        .bind(id.as_str())
        .fetch_one(owner)
        .await?;
        assert_eq!(reason, "deadline_expired");
    }
    Ok(())
}

async fn delivery_goal(
    runtime: &PgRuntime,
    store: &PgOutboxStore<()>,
    message: &rss_transactional_messaging::outbox::OutboxMessage,
) -> anyhow::Result<bool> {
    Ok(runtime
        .local_tx_with_context(
            message.binding,
            deadline(),
            (store.writer(), message),
            |(writer, message), tx| {
                Box::pin(async move { writer.is_delivery_published(tx, message).await })
            },
        )
        .await
        .into_result()?)
}

async fn expire_claim(owner: &sqlx::PgPool, epoch: i64, id: &MessageId) -> anyhow::Result<()> {
    let mut tx = fixture_tx(owner, epoch).await?;
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET lease_until=clock_timestamp() WHERE message_id=$1 AND status='publishing'")
        .bind(id.as_str()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
