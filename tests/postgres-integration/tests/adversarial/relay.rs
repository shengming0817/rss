use super::*;
mod fencing;
mod probe;
use rss_transactional_messaging::{
    message::*,
    observability::{TransactionalMessagingEmitter, TransactionalMessagingObservation},
    outbox::*,
    transport::PublishOutcome,
};
use rss_transactional_messaging_runtime::relay::relay_once;
use rss_transactional_messaging_testkit::memory::MemoryPublisher;
struct Emitter;
impl TransactionalMessagingEmitter for Emitter {
    fn emit(&self, _: TransactionalMessagingObservation) {}
}

pub(super) async fn run(runtime: Arc<PgRuntime>, owner: &sqlx::PgPool) -> anyhow::Result<()> {
    let budget = DeliveryBudget::new(
        Duration::from_secs(8),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )?;
    assert!(
        DeliveryBudget::new(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(1)
        )
        .is_err(),
        "short configured lease is rejected before a provider can be composed"
    );
    for (case, window, expected, broker_calls) in [
        ("normal", None, "published", 1),
        ("short-window", Some(2_i64), "pending", 0),
        ("expired-window", Some(-1_i64), "dead_letter", 0),
    ] {
        let id = format!("real-relay-{case}");
        let tenant = crate::fixture_tenant();
        let store = seed(runtime.clone(), &id, &id, tenant, budget).await?;
        if let Some(seconds) = window {
            sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()+$2*interval '1 second' WHERE message_id=$1")
                .bind(&id).bind(seconds).execute(owner).await?;
        }
        if case == "normal" {
            probe::measure(owner, &store).await?;
        } else {
            let publisher = MemoryPublisher::new([PublishOutcome::Confirmed(())]);
            let report = relay_once(
                crate::execution(crate::fixture_tenant(), 1),
                &*store,
                &publisher,
                &Timer::new(),
                &Emitter,
                std::num::NonZeroUsize::MIN,
            )
            .await?;
            assert_eq!(report.claimed(), 1);
            assert_eq!(publisher.message_ids().len(), broker_calls);
        }
        let actual: String = sqlx::query_scalar(
            "SELECT status FROM rss_transactional_messaging.outbox WHERE message_id=$1",
        )
        .bind(&id)
        .fetch_one(owner)
        .await?;
        assert_eq!(actual, expected);
    }
    mixed_sources(runtime.clone(), owner, budget).await?;
    fencing::run(runtime, owner, budget).await
}

async fn mixed_sources(
    runtime: Arc<PgRuntime>,
    owner: &sqlx::PgPool,
    budget: DeliveryBudget,
) -> anyhow::Result<()> {
    let tenant = crate::fixture_tenant();
    let store = seed(
        runtime.clone(),
        "broker-healthy",
        "broker-mixed",
        tenant,
        budget,
    )
    .await?;
    seed(
        runtime.clone(),
        "broker-corrupt",
        "broker-mixed",
        tenant,
        budget,
    )
    .await?;
    deny_unproven_quarantine(owner).await?;
    seed(
        runtime.clone(),
        "broker-replaced",
        "broker-mixed",
        tenant,
        budget,
    )
    .await?;
    replace_sources(owner, tenant).await?;
    let publisher = MemoryPublisher::new([PublishOutcome::Confirmed(())]);
    let report = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &*store,
        &publisher,
        &Timer::new(),
        &Emitter,
        std::num::NonZeroUsize::try_from(3usize)?,
    )
    .await?;
    assert_eq!(report.published(), 1);
    assert_eq!(
        publisher.message_ids(),
        [MessageId::parse("broker-healthy")?]
    );
    let isolated: bool=sqlx::query_scalar("SELECT source_corrupt AND status='dead_letter' FROM rss_transactional_messaging.outbox WHERE message_id='broker-corrupt'").fetch_one(owner).await?;
    assert!(isolated);
    let replaced: bool = sqlx::query_scalar("SELECT source_corrupt AND status='dead_letter' FROM rss_transactional_messaging.outbox WHERE message_id='broker-replaced'").fetch_one(owner).await?;
    assert!(replaced);
    Ok(())
}

async fn deny_unproven_quarantine(owner: &sqlx::PgPool) -> anyhow::Result<()> {
    let mut forced = owner.begin().await?;
    let denied = sqlx::query("SELECT rss_transactional_messaging.settle_outbox(tenant_id,seq,lease_token,(extract(epoch FROM lease_until)*1000000)::bigint,'source_corrupt',NULL,NULL)
        FROM rss_transactional_messaging.claim_outbox(current_setting('rss.tenant_id')::uuid,'broker-mixed',1,64,60000)")
        .fetch_all(&mut *forced).await;
    assert!(
        matches!(denied, Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("PZ005"))
    );
    forced.rollback().await?;
    Ok(())
}

async fn replace_sources(
    owner: &sqlx::PgPool,
    tenant: rss_request_context::TenantId,
) -> anyhow::Result<()> {
    let template = message("broker-replaced");
    let original = template.metadata();
    let replacement = MessageEnvelope::new(
        template.id().clone(),
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                tenant,
                original.occurred_at(),
                MessagingDomain::parse("broker-mixed")?,
                original.route().clone(),
                original.contract().clone(),
            ),
            MessageMetadataExtensions::default(),
        ),
        vec![2],
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET payload=$1,fingerprint=$2 WHERE message_id='broker-replaced'")
        .bind(replacement.payload()).bind(MessageFingerprint::of(&replacement).as_bytes().as_slice()).execute(owner).await?;

    // The transplanted content has valid authored and body seals but belongs to the sibling.
    sqlx::query("UPDATE rss_transactional_messaging.outbox dst SET envelope=src.envelope,payload=src.payload,fingerprint=src.fingerprint,
        body_digest=src.body_digest,authored_evidence=src.authored_evidence FROM rss_transactional_messaging.outbox src
        WHERE dst.message_id='broker-corrupt' AND src.message_id='broker-healthy'").execute(owner).await?;
    Ok(())
}

pub(super) async fn seed(
    runtime: Arc<PgRuntime>,
    id: &str,
    domain: &str,
    tenant: rss_request_context::TenantId,
    budget: DeliveryBudget,
) -> anyhow::Result<Arc<PgOutboxStore<()>>> {
    let template = message(id);
    let m = template.metadata();
    let domain = MessagingDomain::parse(domain)?;
    let envelope = MessageEnvelope::new(
        template.id().clone(),
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                tenant,
                m.occurred_at(),
                domain.clone(),
                m.route().clone(),
                m.contract().clone(),
            ),
            MessageMetadataExtensions::default(),
        ),
        vec![1],
    );
    let store = Arc::new(PgOutboxStore::<()>::new(runtime.clone(), domain, budget)?);
    let append_store = store.clone();
    runtime
        .local_tx(crate::execution(tenant, 1), deadline(), move |tx| {
            Box::pin(async move {
                append_store
                    .append(tx, PendingMessage::new(envelope))
                    .await
                    .map_err(Into::into)
            })
        })
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?;
    Ok(store)
}
