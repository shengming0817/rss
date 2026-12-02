/* rss-ci
[[risk_group]]
id = "reconcile-postgres.messaging"
owner_package = "rss-reconcile-postgres"
owns_containers = true
no_default_features = true
features = ["messaging"]
inputs = ["src/messaging.rs"]
*/
#[path = "../../fixtures/message_fence.rs"]
pub mod fence;
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
pub mod support;
use rss_reconcile::{ReconcileStep, ResourceSet};
use rss_reconcile_postgres::{PgMessagingStore, PgStore, ProtectedStep};
use rss_request_context::TenantId;
use rss_transactional_messaging::{
    fence::{Epoch, ExecutionBinding},
    message::*,
    outbox::{OutboxWriter, PendingMessage},
    policy::OperationDeadline,
};
use rss_transactional_messaging_postgres::{
    PgConfig, PgError, PgOutboxWriter, PgPassword, PgPrivateCa, PgRuntime,
};
use std::{sync::Arc, time::Duration};
use support::*;

fn binding(tenant: &str) -> anyhow::Result<ExecutionBinding> {
    Ok(ExecutionBinding::new(
        fence::storage(),
        TenantId::parse(tenant)?,
        Epoch::new(1)?,
    ))
}
fn deadline() -> OperationDeadline {
    OperationDeadline::from_remaining(Duration::from_secs(10))
}
async fn runtime(db: &pg::Database) -> anyhow::Result<Arc<PgRuntime>> {
    let p = db.tls.params();
    let config = PgConfig::new(
        &p.host,
        p.port,
        &p.database,
        "proof_writer",
        PgPassword::new("fixture-only"),
        PgPrivateCa::from_pem(db.tls.ca_pem().as_bytes().to_vec())?,
    );
    Ok(Arc::new(
        PgRuntime::connect(config, pg_clock::TestClock, fence::storage()).await?,
    ))
}
async fn prepare(db: &pg::Database) -> anyhow::Result<Arc<PgRuntime>> {
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS")
        .execute(&db.admin)
        .await?;
    sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
        .execute(&db.admin)
        .await?;
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO proof_writer;
        GRANT SELECT ON rss_transactional_messaging.policy,rss_transactional_messaging.outbox TO proof_writer;
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO proof_writer").execute(&db.admin).await?;
    fence::provision(&db.admin).await?;
    runtime(db).await
}
fn message(id: &str) -> anyhow::Result<MessageEnvelope<Vec<u8>>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    Ok(MessageEnvelope::new(
        MessageId::parse(id)?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                TenantId::parse(pg::TENANT)?,
                Timepoint::try_from(1_i64)?,
                MessagingDomain::parse("integration")?,
                MessageRoute::parse("created")?,
                ContractIdentity::new(
                    ContractId::parse("integration.created")?,
                    ContractVersion::from_major(1)?,
                    SchemaDigest::parse(&format!("sha256:{}", "a".repeat(64)))?,
                ),
            ),
            MessageMetadataExtensions::default(),
        ),
        vec![1, 2, 3],
    ))
}

#[tokio::test]
async fn original_owner_settles_wake_protected_write_and_outbox_together() -> anyhow::Result<()> {
    pg::prove_with(&[SCHEMA], prepare, settlement, async |rt| rt.close().await).await
}

async fn settlement(db: &pg::Database, rt: &Arc<PgRuntime>) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    let b = binding(pg::TENANT)?;
    let bridge = PgMessagingStore::new(rt.clone(), b, deadline()).await?;
    for (id, commit) in [("rollback", false), ("commit", true)] {
        let t = target(pg::TENANT, id, "source")?;
        wake(&store, &t, &[], &c).await?;
        let claim = claim(&store, &t, &c).await?;
        let wake_target = target(pg::TENANT, id, "follow-up")?;
        let msg = message(id)?;
        let outbox = PgOutboxWriter::new(rt.clone(), msg.metadata().domain().clone());
        let attempt = rt
            .local_tx_with_context(
                b,
                deadline(),
                (&bridge, &claim, &wake_target, Some(msg)),
                move |(bridge, claim, target, msg), tx| {
                    Box::pin(async move {
                        bridge
                            .wake_in(
                                tx,
                                target,
                                &ResourceSet::empty(target.scope().tenant()),
                                (),
                                |_, _| Box::pin(async { Ok(()) }),
                            )
                            .await?;
                        let msg = msg
                            .take()
                            .ok_or_else(|| PgError::from(sqlx::Error::RowNotFound))?;
                        let answer = bridge
                            .protect_in(tx, claim, (), move |_, tx| {
                                Box::pin(async move {
                                    tx.with_connection(move |conn| {
                                        Box::pin(async move {
                                            sqlx::query(
                                                "INSERT INTO public.business_changes VALUES($1)",
                                            )
                                            .bind(id)
                                            .execute(conn)
                                            .await?;
                                            Ok(())
                                        })
                                    })
                                    .await?;
                                    outbox.append(tx, PendingMessage::new(msg)).await?;
                                    Ok(ProtectedStep::Ready(()))
                                })
                            })
                            .await?;
                        assert!(matches!(answer, ReconcileStep::Ready(())));
                        if commit {
                            Ok(())
                        } else {
                            Err(PgError::EffectInvariant)
                        }
                    })
                },
            )
            .await;
        let committed = attempt.fold(
            |_| Ok(true),
            Err,
            |error| match error {
                PgError::EffectInvariant => Ok(false),
                other => Err(other),
            },
            Err,
            Err,
            Err,
        )?;
        assert_eq!(committed, commit);
        let state:(String,i64,i64,i64)=sqlx::query_as("SELECT result,
                (SELECT count(*) FROM rss_reconcile.targets WHERE reconciler=$1 AND entity='follow-up'),
                (SELECT count(*) FROM public.business_changes WHERE id=$1),
                (SELECT count(*) FROM rss_transactional_messaging.outbox WHERE message_id=$1)
                FROM rss_reconcile.targets WHERE reconciler=$1 AND entity='source'").bind(id).fetch_one(&db.admin).await?;
        let n = i64::from(commit);
        assert_eq!(
            state,
            (
                (if commit { "applied" } else { "running" }).to_owned(),
                n,
                n,
                n
            )
        );
    }
    provenance(db, rt, &bridge).await
}

async fn provenance(
    db: &pg::Database,
    rt: &Arc<PgRuntime>,
    bridge: &PgMessagingStore,
) -> anyhow::Result<()> {
    let b = binding(pg::TENANT)?;
    let foreign = runtime(db).await?;
    for (owner, scope) in [(&foreign, b), (rt, binding(pg::OTHER)?)] {
        let t = target(pg::TENANT, "foreign", "denied")?;
        let entered = std::sync::atomic::AtomicBool::new(false);
        let rejected = owner
            .local_tx_with_context(
                scope,
                deadline(),
                (bridge, &t, &entered),
                |(bridge, t, entered), tx| {
                    Box::pin(async move {
                        bridge
                            .wake_in(
                                tx,
                                t,
                                &ResourceSet::empty(t.scope().tenant()),
                                entered,
                                |entered, _| {
                                    Box::pin(async {
                                        entered.store(true, std::sync::atomic::Ordering::SeqCst);
                                        Ok(())
                                    })
                                },
                            )
                            .await
                    })
                },
            )
            .await;
        assert!(rejected.fold(
            |_| false,
            |_| false,
            |_| true,
            |_| false,
            |_| false,
            |_| true
        ));
        assert!(!entered.load(std::sync::atomic::Ordering::SeqCst));
    }
    foreign.close().await;
    Ok(())
}
