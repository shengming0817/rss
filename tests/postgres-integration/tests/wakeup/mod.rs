//! Real-PG scheduling snapshots share claim eligibility without acquiring message ownership.
use super::{Timer, deadline, message, outbox_budget};
use rss_request_context::{Clock, TenantId};
use rss_transactional_messaging::{
    error::MessagingErrorKind, message::*, outbox::*, policy::OperationDeadline,
};
use rss_transactional_messaging_postgres::{PgOutboxStore, PgRuntime};
use sqlx::PgPool;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

fn event(
    id: &str,
    tenant: TenantId,
    domain: &str,
    partition: Option<&str>,
) -> MessageEnvelope<Vec<u8>> {
    let template = message(id);
    let m = template.metadata();
    MessageEnvelope::new(
        template.id().clone(),
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                tenant,
                m.occurred_at(),
                MessagingDomain::parse(domain).expect("domain"),
                m.route().clone(),
                m.contract().clone(),
            ),
            MessageMetadataExtensions::new(
                None,
                partition.map(|key| PartitionKey::parse(key).expect("partition")),
                None,
                Default::default(),
            ),
        ),
        template.payload().clone(),
    )
}

async fn append(
    runtime: &Arc<PgRuntime>,
    events: Vec<MessageEnvelope<Vec<u8>>>,
) -> anyhow::Result<()> {
    let tenant = events[0].metadata().tenant_id();
    let writer = PgOutboxStore::<()>::new(
        runtime.clone(),
        events[0].metadata().domain().clone(),
        outbox_budget(Duration::from_secs(60)),
    )?;
    runtime
        .local_tx(crate::execution(tenant, 1), deadline(), move |tx| {
            Box::pin(async move {
                let partitions = events
                    .iter()
                    .filter_map(|m| m.metadata().partition().cloned())
                    .collect::<Vec<_>>();
                tx.prepare_outbox_partitions(&partitions).await?;
                for event in events {
                    assert_eq!(
                        writer.append(tx, PendingMessage::new(event)).await?,
                        AppendOutcome::Inserted
                    );
                }
                Ok(())
            })
        })
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?;
    Ok(())
}

pub(super) async fn run(runtime: Arc<PgRuntime>, owner: &PgPool) -> anyhow::Result<()> {
    let tenant = message("wakeup").metadata().tenant_id();
    let scoped = runtime.clone();
    snapshots(&runtime, &scoped, owner, tenant).await?;
    partition_and_lease(&scoped, owner, tenant).await?;
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid",
    )
    .bind(tenant.to_string())
    .execute(owner)
    .await?;
    let store = PgOutboxStore::<()>::new(
        scoped.clone(),
        MessagingDomain::parse("wakeup.scope")?,
        outbox_budget(Duration::from_secs(60)),
    )?;
    let error = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await
        .expect_err("fenced scheduling rejected");
    let multi = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("wakeup.scope")?,
        outbox_budget(Duration::from_secs(60)),
    )?;
    let other = TenantId::parse("22222222-2222-2222-2222-222222222222")?;
    let admitted = multi
        .next_wakeup(crate::execution(other, 1), deadline())
        .await?;
    assert!(
        admitted.due_now() && admitted.next_deadline().is_none(),
        "explicitly selecting another tenant succeeds on the same runtime"
    );
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=1 WHERE tenant_id=$1::uuid",
    )
    .bind(tenant.to_string())
    .execute(owner)
    .await?;
    assert_eq!(error.kind(), MessagingErrorKind::OwnershipLost);
    Ok(())
}

async fn snapshots(
    runtime: &Arc<PgRuntime>,
    scoped: &Arc<PgRuntime>,
    owner: &PgPool,
    tenant: TenantId,
) -> anyhow::Result<()> {
    let other = TenantId::parse("22222222-2222-2222-2222-222222222222")?;
    let store = PgOutboxStore::<()>::new(
        scoped.clone(),
        MessagingDomain::parse("wakeup.scope")?,
        outbox_budget(Duration::from_secs(60)),
    )?;
    append(
        runtime,
        vec![event("wakeup.other-tenant", other, "wakeup.scope", None)],
    )
    .await?;
    append(
        runtime,
        vec![event("wakeup.other-domain", tenant, "wakeup.other", None)],
    )
    .await?;
    let idle = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await?;
    assert!(!idle.due_now());
    assert!(
        idle.next_deadline().is_none(),
        "unselected tenant/domain cannot affect this operation"
    );
    ready_snapshot(scoped, &store, owner, tenant).await?;
    contended_snapshot(&store, owner).await
}

async fn ready_snapshot(
    scoped: &Arc<PgRuntime>,
    store: &PgOutboxStore<()>,
    owner: &PgPool,
    tenant: TenantId,
) -> anyhow::Result<()> {
    append(
        scoped,
        vec![
            event("wakeup.ready", tenant, "wakeup.scope", None),
            event(
                "wakeup.later",
                tenant,
                "wakeup.scope",
                Some("ordered-later"),
            ),
            event("wakeup.future", tenant, "wakeup.scope", None),
        ],
    )
    .await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()+interval '10 seconds' WHERE message_id='wakeup.future'").execute(owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()+interval '1 day' WHERE message_id='wakeup.later'").execute(owner).await?;
    let before: Vec<serde_json::Value> = sqlx::query_scalar("SELECT to_jsonb(o) FROM rss_transactional_messaging.outbox o WHERE domain='wakeup.scope' ORDER BY seq").fetch_all(owner).await?;
    let start = Timer::new().now();
    let wake = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await?;
    assert!(wake.due_now());
    let next = wake
        .next_deadline()
        .expect("due work must not hide the future retry");
    assert!(next.instant() > start && next.instant() <= start + Duration::from_secs(10));
    let after: Vec<serde_json::Value> = sqlx::query_scalar("SELECT to_jsonb(o) FROM rss_transactional_messaging.outbox o WHERE domain='wakeup.scope' ORDER BY seq").fetch_all(owner).await?;
    assert_eq!(
        before, after,
        "scheduling cannot alter ownership or durable state"
    );
    Ok(())
}

async fn contended_snapshot(store: &PgOutboxStore<()>, owner: &PgPool) -> anyhow::Result<()> {
    let mut locked = owner.begin().await?;
    sqlx::query("SELECT seq FROM rss_transactional_messaging.outbox WHERE message_id='wakeup.ready' FOR UPDATE").execute(&mut *locked).await?;
    assert!(
        store
            .claim_partition_heads(
                crate::execution(crate::fixture_tenant(), 1),
                NonZeroUsize::MIN,
                deadline()
            )
            .await
            .into_result()?
            .is_empty()
    );
    let contended = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await?;
    assert!(
        contended.due_now() && contended.next_deadline().is_some(),
        "a contended due row must not hide a future timer or block the snapshot"
    );
    locked.rollback().await?;
    assert!(
        store
            .next_wakeup(
                crate::execution(crate::fixture_tenant(), 1),
                OperationDeadline::from_remaining(Duration::ZERO)
            )
            .await
            .is_err()
    );
    Ok(())
}

async fn partition_and_lease(
    runtime: &Arc<PgRuntime>,
    owner: &PgPool,
    tenant: TenantId,
) -> anyhow::Result<()> {
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("wakeup.ordered")?,
        outbox_budget(Duration::from_secs(60)),
    )?;
    append(
        runtime,
        vec![
            event("wakeup.head", tenant, "wakeup.ordered", Some("head")),
            event("wakeup.tail", tenant, "wakeup.ordered", Some("head")),
        ],
    )
    .await?;
    let claim = store
        .claim_partition_heads(
            crate::execution(crate::fixture_tenant(), 1),
            NonZeroUsize::MIN,
            deadline(),
        )
        .await
        .into_result()?
        .into_iter()
        .next()
        .expect("head");
    let held = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await?;
    assert!(
        !held.due_now(),
        "a held head blocks its already-due successor"
    );
    assert!(
        held.next_deadline().is_some(),
        "held lease schedules recovery"
    );
    store
        .settle(claim, OutboxSettlement::Retry, deadline())
        .await
        .into_result()?;
    retry_and_expiry(&store, owner).await?;
    drain_ordered(&store).await
}

async fn retry_and_expiry(store: &PgOutboxStore<()>, owner: &PgPool) -> anyhow::Result<()> {
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()+interval '10 seconds' WHERE message_id='wakeup.head'").execute(owner).await?;
    let retry = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await?;
    assert!(!retry.due_now());
    assert!(retry.next_deadline().is_some());
    assert!(
        store
            .claim_partition_heads(
                crate::execution(crate::fixture_tenant(), 1),
                NonZeroUsize::MIN,
                deadline()
            )
            .await
            .into_result()?
            .is_empty()
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()-interval '1 second' WHERE message_id='wakeup.head'").execute(owner).await?;
    assert!(
        store
            .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?
            .due_now()
    );
    expired_lease(store, owner).await
}

async fn expired_lease(store: &PgOutboxStore<()>, owner: &PgPool) -> anyhow::Result<()> {
    let claim = store
        .claim_partition_heads(
            crate::execution(crate::fixture_tenant(), 1),
            NonZeroUsize::MIN,
            deadline(),
        )
        .await
        .into_result()?
        .into_iter()
        .next()
        .expect("retry due");
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id='wakeup.head'").execute(owner).await?;
    assert!(
        store
            .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?
            .due_now(),
        "expired publishing lease is due"
    );
    assert!(
        store
            .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?
            .next_deadline()
            .is_none()
    );
    drop(claim); // This intentionally leaves the original expired lease for durable recovery.
    Ok(())
}

async fn drain_ordered(store: &PgOutboxStore<()>) -> anyhow::Result<()> {
    let reclaimed = store
        .claim_partition_heads(
            crate::execution(crate::fixture_tenant(), 1),
            NonZeroUsize::MIN,
            deadline(),
        )
        .await
        .into_result()?
        .into_iter()
        .next()
        .expect("expired lease recovery");
    store
        .settle(reclaimed, OutboxSettlement::Published(()), deadline())
        .await
        .into_result()?;
    assert!(
        store
            .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?
            .due_now(),
        "publishing the head admits its successor"
    );
    let tail = store
        .claim_partition_heads(
            crate::execution(crate::fixture_tenant(), 1),
            NonZeroUsize::MIN,
            deadline(),
        )
        .await
        .into_result()?
        .into_iter()
        .next()
        .expect("tail");
    store
        .settle(tail, OutboxSettlement::Published(()), deadline())
        .await
        .into_result()?;
    let idle = store
        .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
        .await?;
    assert!(!idle.due_now() && idle.next_deadline().is_none());
    Ok(())
}
