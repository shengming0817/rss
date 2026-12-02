//! Original source ownership survives lease renewal, epoch promotion and a new storage lineage.
use super::*;
use rss_transactional_messaging::fence::{ExecutionBinding, StorageIdentity};
use rss_transactional_messaging::outbox::OutboxSettlement;

struct Bound(ExecutionBinding);
impl IngressValidator<Vec<u8>> for Bound {
    fn validate(
        &self,
        challenge: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        Ok(challenge.verified(self.0))
    }
}

fn effect() -> Effect {
    Effect {
        gate: None,
        reject: false,
        fail: false,
    }
}

async fn append(
    runtime: &Arc<PgRuntime>,
    binding: ExecutionBinding,
    id: &str,
    partition: Option<&str>,
) -> anyhow::Result<()> {
    let writer = PgOutboxWriter::new(runtime.clone(), domain()?);
    let partition = partition.map(PartitionKey::parse).transpose()?;
    let message = PendingMessage::new(message_partition(id, "orders", partition)?);
    let partitions = message.partition().cloned().into_iter().collect::<Vec<_>>();
    committed(
        runtime
            .local_tx_with_context(
                binding,
                deadline(),
                (writer, Some(message), partitions),
                |(writer, message, partitions), tx| {
                    Box::pin(async move {
                        tx.prepare_outbox_partitions(partitions).await?;
                        writer
                            .append(
                                tx,
                                message.take().ok_or_else(|| {
                                    sqlx::Error::Protocol("fixture callback repeated".into())
                                })?,
                            )
                            .await
                            .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                        Ok(())
                    })
                },
            )
            .await,
    )
}

async fn original_sources(f: &Fixture) -> anyhow::Result<Vec<serde_json::Value>> {
    Ok(sqlx::query_scalar("SELECT to_jsonb(o) FROM rss_transactional_messaging.outbox o WHERE message_id LIKE 'original-old-%' ORDER BY message_id")
        .fetch_all(&f.owner).await?)
}

async fn scoped(worker: Arc<PgRuntime>) -> anyhow::Result<PgLocalProjection<Effect, Key>> {
    Ok(
        Arc::try_unwrap(Fixture::projection_on(worker, effect()).await?)
            .map_err(|_| anyhow::anyhow!("fresh projection already shared"))?
            .with_original_binding(),
    )
}

#[tokio::test]
async fn only_the_original_binding_automatically_selects_sources() -> anyhow::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(90),
        Box::pin(run(false, None, scenario)),
    )
    .await?
}

#[allow(
    clippy::cognitive_complexity,
    reason = "The ordered fixture must carry the same sources and leases across epoch promotion."
)]
async fn scenario(f: &Fixture) -> anyhow::Result<()> {
    let old = execution(tenant(), 1);
    let current = execution(tenant(), 2);
    let limit = NonZeroUsize::try_from(8usize)?;
    let legacy = f.projection(effect()).await?;
    append(&f.producer, old, "original-old-dead", None).await?;
    let mut batch = collect_batch(legacy.project_batch(
        old,
        &RejectIngress,
        limit,
        deadline(),
        Duration::from_secs(2),
    ))
    .await?;
    assert_eq!(batch.len(), 1);
    assert!(matches!(
        batch.remove(0).into_outcome()?,
        PgProjectionOutcome::Rejected(_)
    ));

    let relay = PgOutboxStore::<()>::new(
        f.worker.clone(),
        domain()?,
        DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )?,
    )?;
    append(&f.producer, old, "original-dr-selected", None).await?;
    let published = relay
        .claim_partition_heads(old, NonZeroUsize::MIN, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("original DR source"))?;
    relay
        .settle(published, OutboxSettlement::Published(()), deadline())
        .await
        .into_result()?;
    append(&f.producer, old, "original-old-leased", None).await?;
    let leased = relay
        .claim_partition_heads(old, limit, deadline())
        .await
        .into_result()?;
    assert_eq!(leased.into_iter().count(), 1);
    append(&f.producer, old, "original-old-pending", None).await?;
    append(&f.producer, old, "original-old-head", Some("ordered")).await?;
    let before = original_sources(f).await?;
    assert_eq!(before.len(), 4);

    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid",
    )
    .bind(tenant().to_string())
    .execute(&f.owner)
    .await?;
    let local = scoped(f.worker.clone()).await?;
    assert!(!local.has_dead_letters(current, deadline()).await?);
    assert!(legacy.has_dead_letters(current, deadline()).await?);
    let empty = local.next_wakeup(current, deadline()).await?;
    assert!(!empty.due_now() && empty.next_deadline().is_none());
    assert!(legacy.next_wakeup(current, deadline()).await?.due_now());
    let mut peer_cursor = f.owner.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('rss-tmsg-claim:'||$1||':orders:original',0))")
        .bind(current.tenant().to_string()).execute(&mut *peer_cursor).await?;
    let validator = Bound(current);
    let empty = local
        .project_batch(
            current,
            &validator,
            limit,
            deadline(),
            Duration::from_secs(2),
        )
        .await?;
    assert_eq!(
        empty.scan_progress(),
        rss_transactional_messaging::outbox::OutboxScanProgress::Complete
    );
    drop(empty);
    peer_cursor.rollback().await?;

    append(
        &f.producer,
        current,
        "original-current-behind-head",
        Some("ordered"),
    )
    .await?;
    append(&f.producer, current, "original-current-ready", None).await?;
    schedule_retry(f, current, 86_400).await?;
    let timed = local.next_wakeup(current, deadline()).await?;
    assert!(!timed.due_now() && timed.next_deadline().is_some());
    assert!(
        collect_batch(local.project_batch(
            current,
            &Bound(current),
            limit,
            deadline(),
            Duration::from_secs(2)
        ))
        .await?
        .is_empty()
    );
    schedule_retry(f, current, -1).await?;
    let mut ready = collect_batch(local.project_batch(
        current,
        &Bound(current),
        limit,
        deadline(),
        Duration::from_secs(2),
    ))
    .await?;
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].message_id().as_str(), "original-current-ready");
    assert_eq!(
        committed_projection(ready.remove(0).into_outcome()?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        f.state("original-current-behind-head").await?,
        (0, 0, None, "pending".into())
    );
    assert_eq!(original_sources(f).await?, before);

    // Default relay can take over the live old lease. Its restamped claim leaves the origin unchanged.
    let takeovers = relay
        .claim_partition_heads(current, limit, deadline())
        .await
        .into_result()?;
    let lease = takeovers
        .into_iter()
        .find(|claim| {
            PgOutboxStore::<()>::message(claim).message_id().as_str() == "original-old-leased"
        })
        .ok_or_else(|| anyhow::anyhow!("default relay did not take over the old lease"))?;
    relay
        .settle(lease, OutboxSettlement::Retry, deadline())
        .await
        .into_result()?;
    let coordinates: (i64, i64) = sqlx::query_as("SELECT source_epoch,claim_epoch FROM rss_transactional_messaging.outbox WHERE message_id='original-old-leased'").fetch_one(&f.owner).await?;
    assert_eq!(coordinates, (1, 2));
    let empty = local.next_wakeup(current, deadline()).await?;
    assert!(!empty.due_now() && empty.next_deadline().is_none());

    let recovered = check_explicit_recovery(f, current, &local).await?;
    check_new_lineage(f, recovered).await
}

async fn check_new_lineage(f: &Fixture, prior: ExecutionBinding) -> anyhow::Result<()> {
    append(&f.producer, prior, "original-prior-lineage", None).await?;
    let storage = StorageIdentity::new(prior.storage().target(), [3; 16])?;
    sqlx::query(
        "UPDATE rss_transactional_messaging.storage_lineage SET lineage=$1 WHERE singleton",
    )
    .bind(storage.lineage().as_slice())
    .execute(&f.owner)
    .await?;
    let binding = ExecutionBinding::new(storage, prior.tenant(), prior.epoch());
    let worker = Arc::new(PgRuntime::connect(f.config.clone(), Timer::new(), storage).await?);
    let projection = scoped(worker.clone()).await?;
    let empty = projection.next_wakeup(binding, deadline()).await?;
    assert!(!empty.due_now() && empty.next_deadline().is_none());
    append(&worker, binding, "original-new-lineage", None).await?;
    let mut batch = collect_batch(projection.project_batch(
        binding,
        &Bound(binding),
        NonZeroUsize::try_from(8usize)?,
        deadline(),
        Duration::from_secs(2),
    ))
    .await?;
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].message_id().as_str(), "original-new-lineage");
    assert_eq!(
        committed_projection(batch.remove(0).into_outcome()?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        f.state("original-prior-lineage").await?,
        (0, 0, None, "pending".into())
    );
    worker.close().await;
    Ok(())
}

async fn owner_tx(
    f: &Fixture,
    binding: ExecutionBinding,
) -> anyhow::Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = f.owner.begin().await?;
    sqlx::query("SELECT set_config('rss.execution_epoch',$1,true)")
        .bind(binding.epoch().get().to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

async fn schedule_retry(
    f: &Fixture,
    binding: ExecutionBinding,
    seconds: i32,
) -> anyhow::Result<()> {
    let mut tx = owner_tx(f, binding).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()+$1::int*interval '1 second' WHERE message_id='original-current-ready'")
        .bind(seconds).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn check_explicit_recovery(
    f: &Fixture,
    binding: ExecutionBinding,
    projection: &PgLocalProjection<Effect, Key>,
) -> anyhow::Result<ExecutionBinding> {
    use rss_transactional_messaging_recovery::{
        Authorization, Authorizer, Challenge, Error, OperationId, Version, authorize_dr, dr::*,
    };
    struct AllowFixture;
    impl Authorizer for AllowFixture {
        async fn authorize(
            &self,
            challenge: Challenge<'_>,
            _: OperationDeadline,
        ) -> Result<Authorization, Error> {
            Ok(challenge.authorized())
        }
    }
    let source = message("original-dr-selected", "orders")?;
    let operation = OperationId::new();
    let timer = Timer::new();
    let plan = authorize_dr(
        &AllowFixture,
        Plan::new(
            binding.tenant(),
            operation,
            binding.storage(),
            binding.epoch(),
            RestoreEvidence::new([3; 32], [4; 32])?,
            vec![Member::Outbox {
                message: source.id().clone(),
                fingerprint: MessageFingerprint::of(&source),
                version: Version::new(1)?,
            }],
        )?,
        &timer,
        timer.cutoff(),
    )
    .await?;
    sqlx::raw_sql(
        "CREATE ROLE projection_dr LOGIN PASSWORD 'fixture-only' NOBYPASSRLS;
        GRANT USAGE ON SCHEMA rss_transactional_messaging TO projection_dr;
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.check_execution(),
        rss_transactional_messaging.apply_dr(uuid,bytea,text,jsonb,jsonb,bigint),
        rss_transactional_messaging.read_dr(uuid,bytea) TO projection_dr",
    )
    .execute(&f.owner)
    .await?;
    let dr = PgDrStore::connect(f.dr_config.clone(), Timer::new(), binding.storage()).await?;
    dr.apply(&plan, deadline()).await.into_result()?;
    dr.close().await;
    let current =
        ExecutionBinding::new(binding.storage(), binding.tenant(), binding.epoch().next()?);
    assert!(projection.next_wakeup(current, deadline()).await?.due_now());
    let mut batch = collect_batch(projection.project_batch(
        current,
        &Bound(current),
        NonZeroUsize::try_from(8usize)?,
        deadline(),
        Duration::from_secs(2),
    ))
    .await?;
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].message_id(), source.id());
    assert_eq!(
        committed_projection(batch.remove(0).into_outcome()?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    let settled: bool = sqlx::query_scalar("SELECT d.status='completed' AND o.status='published' AND o.source_epoch=1 FROM rss_transactional_messaging.dr_members d JOIN rss_transactional_messaging.outbox o ON o.seq=d.outbox_seq AND o.tenant_id=d.tenant_id WHERE d.message_id=$1")
        .bind(source.id().as_str()).fetch_one(&f.owner).await?;
    assert!(settled);
    Ok(current)
}
