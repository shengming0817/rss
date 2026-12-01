//! Real PostgreSQL proof of local effect + Inbox + Outbox atomic settlement.
#[path = "local_projection/after_publish.rs"]
mod after_publish;
#[path = "local_projection/batch.rs"]
mod batch;
#[path = "local_projection/claim_progress.rs"]
mod claim_progress;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
#[path = "local_projection/leases.rs"]
mod leases;
#[path = "local_projection/original_binding.rs"]
mod original_binding;
#[path = "local_projection/scale.rs"]
mod scale;
#[path = "local_projection/service_identity.rs"]
mod service_identity;
#[path = "../../fixtures/message_recovery.rs"]
mod support;
use rss_transactional_messaging::observability::TransactionalMessagingTransactionStatus as Status;
use rss_transactional_messaging::{
    inbox::ConsumerGroup,
    message::*,
    outbox::{OutboxDisposition, OutboxRelayStore, OutboxWriter, PendingMessage},
    policy::{DeliveryBudget, LeaseRenewalPolicy, OperationDeadline},
    transaction::*,
};
use rss_transactional_messaging_postgres::*;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use support::{Key, Timer, tenant};
use tokio::sync::Notify;

// Existing assertions inspect a completed batch; production callers consume items as they finish.
async fn collect_batch<F, S>(batch: F) -> Result<Vec<PgProjectionItem>, PgError>
where
    F: std::future::Future<Output = Result<S, PgError>>,
    S: futures::Stream<Item = PgProjectionItem>,
{
    use futures::StreamExt;
    Ok(batch.await?.collect().await)
}

fn deadline() -> OperationDeadline {
    let timer = Timer::new();
    OperationDeadline::from_cutoff(timer.cutoff(), &timer)
}
fn domain() -> anyhow::Result<MessagingDomain> {
    Ok(MessagingDomain::parse("orders")?)
}
fn group() -> anyhow::Result<ConsumerGroup> {
    Ok(ConsumerGroup::parse("projection")?)
}
fn committed<T>(attempt: LocalTxAttempt<T, PgError>) -> anyhow::Result<T> {
    attempt.fold(
        Ok,
        |e| Err(e.into()),
        |e| Err(e.into()),
        |e| Err(e.into()),
        |e| Err(e.into()),
        |e| Err(e.into()),
    )
}
fn projection_attempt(value: PgProjectionOutcome) -> anyhow::Result<PgProjectionAttempt> {
    match value {
        PgProjectionOutcome::Attempt(attempt) => Ok(*attempt),
        _ => anyhow::bail!("expected consumer transaction attempt"),
    }
}
#[track_caller]
fn attempt_status(value: PgProjectionOutcome) -> anyhow::Result<Status> {
    let (outcome, _, cleanup) = projection_attempt(value)?.into_parts();
    assert!(cleanup.is_none(), "unexpected cleanup failure: {cleanup:?}");
    Ok(outcome.status())
}
fn fenced_cleanup(value: PgProjectionOutcome, id: &str) -> anyhow::Result<Status> {
    let (outcome, _, cleanup) = projection_attempt(value)?.into_parts();
    let cleanup = cleanup.ok_or_else(|| anyhow::anyhow!("stale source cleanup must be fenced"))?;
    assert!(cleanup.as_attempt().fold(
        |_| false,
        |_| false,
        |_| false,
        |_| false,
        |_| false,
        |_| true
    ));
    assert_eq!(cleanup.error().messages()[0].id.as_str(), id);
    Ok(outcome.status())
}
fn committed_projection(value: PgProjectionOutcome) -> anyhow::Result<TerminalSettlement> {
    let (outcome, _, cleanup) = projection_attempt(value)?.into_parts();
    assert!(cleanup.is_none());
    outcome.fold(
        |committed| Ok(committed.into_parts().1),
        |_| Err(anyhow::anyhow!("not started")),
        |_| Err(anyhow::anyhow!("rolled back")),
        || Err(anyhow::anyhow!("rollback failed")),
        || Err(anyhow::anyhow!("commit unknown")),
        || Err(anyhow::anyhow!("fenced")),
    )
}
fn uncertain_projection(value: PgProjectionOutcome) -> anyhow::Result<PgProjectionRecovery> {
    let (outcome, recovery, cleanup) = projection_attempt(value)?.into_parts();
    assert!(cleanup.is_none());
    assert_eq!(outcome.status(), Status::CommitUnknown);
    Ok(recovery)
}

fn message(id: &str, domain: &str) -> anyhow::Result<MessageEnvelope<Vec<u8>>> {
    message_partition(id, domain, None)
}
fn message_partition(
    id: &str,
    domain: &str,
    partition: Option<PartitionKey>,
) -> anyhow::Result<MessageEnvelope<Vec<u8>>> {
    let original = support::message(id);
    let authored = AuthoredMessageMetadata::new(
        tenant(),
        original.metadata().occurred_at(),
        MessagingDomain::parse(domain)?,
        original.metadata().route().clone(),
        original.metadata().contract().clone(),
    );
    Ok(MessageEnvelope::new(
        MessageId::parse(id)?,
        MessageMetadata::new(
            authored,
            MessageMetadataExtensions::new(None, partition, None, Default::default()),
        ),
        b"frozen-source".to_vec(),
    ))
}
struct Validator;
impl IngressValidator<Vec<u8>> for Validator {
    fn validate(
        &self,
        c: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        Ok({
            let execution = crate::execution(c.message().metadata().tenant_id(), 1);
            c.verified(execution)
        })
    }
}
struct RejectIngress;
impl IngressValidator<Vec<u8>> for RejectIngress {
    fn validate(
        &self,
        _: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        Err(EnvelopeValidationFailure::UnsupportedContract)
    }
}
#[derive(Clone, Default)]
struct Gate {
    entered: Arc<Notify>,
    resume: Arc<Notify>,
}
struct Effect {
    gate: Option<Gate>,
    reject: bool,
    fail: bool,
}
impl PgConsumerEffect<Vec<u8>> for Effect {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        let mut id = message.id().as_str();
        tx.with_connection_context(&mut id, |id, c| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.effect_a VALUES($1)")
                    .bind(*id)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        if let Some(gate) = &self.gate {
            gate.entered.notify_one();
            gate.resume.notified().await;
        }
        if self.fail {
            return Err(PgConsumerEffectFailure::handler_transient(
                std::io::Error::other("fixture effect failure"),
            ));
        }
        let id = message.id().as_str().to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.effect_b VALUES($1)")
                    .bind(id)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        Ok(if self.reject {
            TerminalDisposition::Rejected(RejectKind::Permanent)
        } else {
            TerminalDisposition::Succeeded
        })
    }
}

struct Fixture {
    owner: PgPool,
    raw_worker: PgPool,
    producer: Arc<PgRuntime>,
    worker: Arc<PgRuntime>,
    config: PgConfig,
    dr_config: PgConfig,
}
impl Fixture {
    async fn append(&self, id: &str, domain: &str) -> anyhow::Result<()> {
        Self::append_on(&self.producer, id, domain).await
    }
    async fn append_on(runtime: &Arc<PgRuntime>, id: &str, domain: &str) -> anyhow::Result<()> {
        let writer = PgOutboxWriter::new(runtime.clone(), MessagingDomain::parse(domain)?);
        let message = PendingMessage::new(message(id, domain)?);
        committed(
            runtime
                .local_tx_with_context(
                    crate::execution(tenant(), 1),
                    deadline(),
                    (writer, Some(message)),
                    |(writer, message), tx| {
                        Box::pin(async move {
                            let message = message.take().ok_or_else(|| {
                                sqlx::Error::Protocol("fixture callback repeated".into())
                            })?;
                            writer
                                .append(tx, message)
                                .await
                                .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
                            Ok(())
                        })
                    },
                )
                .await,
        )
    }
    async fn projection(
        &self,
        effect: Effect,
    ) -> anyhow::Result<Arc<PgLocalProjection<Effect, Key>>> {
        Self::projection_on(self.worker.clone(), effect).await
    }
    async fn projection_on(
        runtime: Arc<PgRuntime>,
        effect: Effect,
    ) -> anyhow::Result<Arc<PgLocalProjection<Effect, Key>>> {
        Self::projection_for(runtime, effect, domain()?, group()?).await
    }
    async fn projection_for<H: PgConsumerEffect<Vec<u8>>>(
        runtime: Arc<PgRuntime>,
        effect: H,
        domain: MessagingDomain,
        group: ConsumerGroup,
    ) -> anyhow::Result<Arc<PgLocalProjection<H, Key>>> {
        let capture = PgRecoveryCapture::new(runtime, Arc::new(Key(1)), deadline()).await?;
        Ok(Arc::new(PgLocalProjection::new(
            capture,
            group,
            domain,
            effect,
            DeliveryBudget::new(
                Duration::from_secs(2),
                Duration::from_millis(400),
                Duration::from_millis(400),
                Duration::from_millis(400),
            )?,
            LeaseRenewalPolicy::from_ttl(Duration::from_secs(2))?,
        )?))
    }
    async fn state(&self, id: &str) -> anyhow::Result<(i64, i64, Option<String>, String)> {
        Ok(sqlx::query_as("SELECT (SELECT count(*) FROM public.effect_a WHERE id=$1),(SELECT count(*) FROM public.effect_b WHERE id=$1),(SELECT disposition FROM rss_transactional_messaging.inbox WHERE message_id=$1 AND consumer_group='projection'),(SELECT status FROM rss_transactional_messaging.outbox WHERE message_id=$1)")
            .bind(id).fetch_one(&self.owner).await?)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_projection_atomicity_scope_and_recovery() -> anyhow::Result<()> {
    let candidate = std::env::var("RSS_LOCAL_PROJECTION_EXAMPLE").ok();
    tokio::time::timeout(
        Duration::from_secs(180),
        Box::pin(run(false, candidate.as_deref(), source_scenarios)),
    )
    .await??;
    if candidate.is_none() {
        tokio::time::timeout(
            Duration::from_secs(180),
            Box::pin(run(true, None, source_scenarios)),
        )
        .await??;
    }
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each sequential provider fault, its durable assertions and cleanup in one scenario."
)]
async fn run(
    latin1: bool,
    candidate: Option<&str>,
    scenario: impl AsyncFnOnce(&Fixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let network = testkit::bridge_network("local-projection").await?;
    let pg = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "local-projection",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let params = pg.params();
    let database = if latin1 {
        "projection_latin1"
    } else {
        &params.database
    };
    let mut options = PgConnectOptions::new()
        .host(&params.host)
        .port(params.port)
        .database(&params.database)
        .options([
            ("rss.tenant_id", "11111111-1111-1111-1111-111111111111"),
            ("rss.storage_target", "01010101010101010101010101010101"),
            ("rss.storage_lineage", "02020202020202020202020202020202"),
            ("rss.execution_epoch", "1"),
        ])
        .username(&params.username)
        .password(&params.password)
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec());
    let mut owner = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(options.clone())
        .await?;
    if latin1 {
        // Exercise installation and first function compilation with non-default SQL settings.
        sqlx::raw_sql("CREATE DATABASE projection_latin1 TEMPLATE template0 ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C'")
            .execute(&owner).await?;
        sqlx::raw_sql("ALTER DATABASE projection_latin1 SET standard_conforming_strings=off")
            .execute(&owner)
            .await?;
        owner.close().await;
        options = options.database(database);
        owner = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options.clone())
            .await?;
    }
    let settings: (String, String) = sqlx::query_as(
        "SELECT current_setting('server_encoding'),current_setting('standard_conforming_strings')",
    )
    .fetch_one(&owner)
    .await?;
    assert_eq!(
        settings,
        if latin1 {
            ("LATIN1".into(), "off".into())
        } else {
            ("UTF8".into(), "on".into())
        }
    );
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; CREATE ROLE projection_producer LOGIN PASSWORD 'fixture-only' NOBYPASSRLS; CREATE ROLE projection_worker LOGIN PASSWORD 'fixture-only' NOBYPASSRLS; CREATE ROLE projection_dr LOGIN PASSWORD 'fixture-only' NOBYPASSRLS;").execute(&owner).await?;
    if let Some(binary) = candidate {
        let mut input =
            testkit::example_process::pg_input(&pg, &params.username, &tenant().to_string());
        input["install"] = true.into();
        input["password"] = params.password.clone().into();
        testkit::example_process::run_binary(binary, &input, Duration::from_secs(60)).await?;
    } else {
        sqlx::raw_sql(MIGRATION_SQL).execute(&owner).await?;
        let mut tx = owner.begin().await?;
        grant_consumer(&mut tx, "projection_worker").await?;
        tx.commit().await?;
    }
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO projection_producer; GRANT SELECT ON rss_transactional_messaging.policy,rss_transactional_messaging.outbox TO projection_producer; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO projection_producer,projection_worker;").execute(&owner).await?;
    sqlx::raw_sql("GRANT SELECT,INSERT ON rss_transactional_messaging.consumer_dead_letter TO projection_worker; CREATE TABLE public.effect_a(id text PRIMARY KEY); CREATE TABLE public.effect_b(id text PRIMARY KEY); GRANT INSERT ON public.effect_a TO projection_worker;").execute(&owner).await?;
    if candidate.is_none() {
        sqlx::raw_sql("GRANT SELECT ON public.effect_a TO projection_worker; GRANT SELECT,INSERT ON public.effect_b TO projection_worker").execute(&owner).await?;
    }
    fence_fixture::provision(&owner).await?;
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO projection_dr;
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.apply_dr(uuid,bytea,text,jsonb,jsonb,bigint),
        rss_transactional_messaging.read_dr(uuid,bytea) TO projection_dr")
        .execute(&owner).await?;
    let config = |user| -> anyhow::Result<PgConfig> {
        Ok(PgConfig::new(
            &params.host,
            params.port,
            database,
            user,
            PgPassword::new("fixture-only"),
            PgPrivateCa::from_pem(pg.ca_pem().as_bytes().to_vec())?,
        ))
    };
    let producer = Arc::new(
        PgRuntime::connect(
            config("projection_producer")?,
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    let worker_config = config("projection_worker")?;
    let worker = Arc::new(
        PgRuntime::connect(
            worker_config.clone(),
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    let raw_worker = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(
            options
                .username("projection_worker")
                .password("fixture-only"),
        )
        .await?;
    let f = Fixture {
        owner,
        raw_worker,
        producer,
        worker,
        config: worker_config,
        dr_config: config("projection_dr")?,
    };
    if let Some(binary) = candidate {
        for (id, domain) in [
            ("candidate-success", "orders"),
            ("candidate-unknown", "billing"),
        ] {
            f.append(id, domain).await?;
        }
        let input =
            testkit::example_process::pg_input(&pg, "projection_worker", &tenant().to_string());
        testkit::example_process::run_binary(binary, &input, Duration::from_secs(60)).await?;
        for (id, domain, group) in [
            ("candidate-success", "orders", "projection"),
            ("candidate-unknown", "billing", "billing-projection"),
        ] {
            service_identity::receipt_matches(&f, id, domain, group).await?;
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.effect_a WHERE id=$1")
                .bind(id)
                .fetch_one(&f.owner)
                .await?;
            assert_eq!(count, 1);
        }
        eprintln!("external-provider-consumer PASS {binary}");
    } else {
        Box::pin(scenario(&f)).await?;
    }
    f.worker.close().await;
    f.producer.close().await;
    f.raw_worker.close().await;
    f.owner.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Drive the ordered, independently boxed real-provider scenarios from one fixture."
)]
async fn source_scenarios(f: &Fixture) -> anyhow::Result<()> {
    for id in ["existing-pending", "existing-published"] {
        let message = message(id, "orders")?;
        sqlx::query("SELECT rss_transactional_messaging.append_outbox($1,$2)")
            .bind(message.canonical_bytes())
            .bind(serde_json::json!({"trace":null,"tenant_authority":null}))
            .execute(&f.owner)
            .await?;
    }
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published' WHERE message_id='existing-published'").execute(&f.owner).await?;
    let projection = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: false,
        })
        .await?;
    let items = collect_batch(projection.project_batch(
        crate::execution(crate::fixture_tenant(), 1),
        &Validator,
        NonZeroUsize::try_from(2usize)?,
        deadline(),
        Duration::from_secs(5),
    ))
    .await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].message_id().as_str(), "existing-pending");
    committed_projection(only(items)?)?;
    assert_eq!(f.state("existing-published").await?.3, "published");
    drop(projection);
    Box::pin(claim_progress::run(f, 272)).await?;
    Box::pin(scale::bounded_windows(f)).await?;
    Box::pin(scale::worker_continuation(f)).await?;
    Box::pin(leases::run(f)).await?;
    Box::pin(batch::run(f)).await?;
    Box::pin(after_publish::run(f)).await?;
    Box::pin(success_and_duplicate(f)).await?;
    Box::pin(service_identity::multiple_domains(f)).await?;
    Box::pin(service_identity::broker_receipt(f)).await?;
    Box::pin(mismatched_execution_preserves_valid_source(f)).await?;
    Box::pin(ingress_rejection(f)).await?;
    Box::pin(batch::corrupt_heads(f)).await?;
    Box::pin(rejected_and_failed(f)).await?;
    Box::pin(redrive_unknown(f)).await?;
    Box::pin(unknown_commit(f)).await?;
    Box::pin(unknown_rollback(f)).await?;
    Box::pin(cleanup_retains_original(f)).await?;
    Box::pin(renewal_and_expiry(f)).await?;
    Box::pin(cancellation_and_restart(f)).await?;
    Box::pin(pool_capacity(f)).await?;
    Box::pin(drifted_dr_output(f)).await?;
    Box::pin(batch::head_admission(f)).await?;
    Box::pin(dr_recovery(f)).await?;
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "Keep the in-flight visibility, canonical commit proof and duplicate assertions in one sequence."
)]
async fn success_and_duplicate(f: &Fixture) -> anyhow::Result<()> {
    f.append("atomic-success", "orders").await?;
    let broker = PgOutboxStore::<()>::new(
        f.worker.clone(),
        domain()?,
        DeliveryBudget::new(
            Duration::from_secs(2),
            Duration::from_millis(400),
            Duration::from_millis(400),
            Duration::from_millis(400),
        )?,
    )?;
    let claim = broker
        .claim_partition_heads(crate::execution(tenant(), 1), NonZeroUsize::MIN, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("broker claim"))?;
    let broker_recovery = broker.settlement_recovery(&claim, OutboxDisposition::Published);
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id='atomic-success'").execute(&f.owner).await?;
    drop(claim);

    let gate = Gate::default();
    let projection = f
        .projection(Effect {
            gate: Some(gate.clone()),
            reject: false,
            fail: false,
        })
        .await?;
    let task = tokio::spawn({
        let projection = projection.clone();
        async move {
            only(
                collect_batch(projection.project_batch(
                    crate::execution(crate::fixture_tenant(), 1),
                    &Validator,
                    NonZeroUsize::MIN,
                    deadline(),
                    Duration::from_secs(5),
                ))
                .await?,
            )
        }
    });
    gate.entered.notified().await;
    assert_eq!(
        f.state("atomic-success").await?,
        (0, 0, None, "publishing".into())
    );
    assert!(
        collect_batch(projection.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5)
        ))
        .await?
        .is_empty()
    );
    gate.resume.notify_one();
    let receipt = committed_projection(task.await??)?;
    assert!(
        broker
            .resolve_settlement(&broker_recovery, deadline())
            .await
            .into_result()?
            .is_none(),
        "a local Inbox effect is not broker confirmation"
    );
    assert_eq!(receipt.disposition(), TerminalDisposition::Succeeded);
    assert_eq!(
        f.state("atomic-success").await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    assert!(
        collect_batch(projection.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5)
        ))
        .await?
        .is_empty()
    );
    Ok(())
}

async fn source_unknown(
    projection: &PgLocalProjection<Effect, Key>,
    result: Result<PgProjectionOutcome, PgError>,
    id: &str,
) -> anyhow::Result<()> {
    let Err(PgError::Outbox(failure)) = result else {
        anyhow::bail!("expected original source settlement failure")
    };
    assert!(failure.attempt().as_attempt().fold(
        |_| false,
        |_| false,
        |_| false,
        |_| false,
        |_| true,
        |_| false
    ));
    let recovery = failure
        .recovery()
        .ok_or_else(|| anyhow::anyhow!("missing source recovery"))?;
    assert_eq!(recovery.message().id.as_str(), id);
    assert_eq!(recovery.disposition(), OutboxDisposition::DeadLetter);
    assert_eq!(
        projection
            .resolve_outbox_settlement(recovery, deadline())
            .await
            .into_result()?,
        Some(OutboxDisposition::DeadLetter)
    );
    Ok(())
}

async fn ingress_rejection(f: &Fixture) -> anyhow::Result<()> {
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: true,
        })
        .await?;
    assert!(
        !p.has_dead_letters(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?
    );
    f.append("ingress-denied", "orders").await?;
    p.inject_next_projection_fault(
        PgTransactionFault::CommitUnknownAfterAck,
        std::future::ready(()),
    )?;
    source_unknown(
        &p,
        only(
            collect_batch(p.project_batch(
                crate::execution(crate::fixture_tenant(), 1),
                &RejectIngress,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5),
            ))
            .await?,
        ),
        "ingress-denied",
    )
    .await?;
    assert_eq!(
        f.state("ingress-denied").await?,
        (0, 0, None, "dead_letter".into())
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_transactional_messaging.inbox WHERE message_id='ingress-denied'",
    )
    .fetch_one(&f.owner)
    .await?;
    assert_eq!(count, 0, "ingress rejection must precede Inbox claiming");
    assert!(
        p.has_dead_letters(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?
    );
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep redrive, lost commit acknowledgement, durable readback and conflicting-terminal assertions together."
)]
async fn redrive_unknown(f: &Fixture) -> anyhow::Result<()> {
    // Preseed the confirmed Redrive state; recovery mutation authorization has its own T2 owner.
    let changed=sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',retry_after=clock_timestamp(),recovery_version=recovery_version+1 WHERE message_id='atomic-rejected' AND status='dead_letter'").execute(&f.owner).await?.rows_affected();
    assert_eq!(changed, 1);
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: true,
        })
        .await?;
    p.inject_next_projection_fault(PgTransactionFault::CommitPending, std::future::ready(()))?;
    let pending = uncertain_projection(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert_eq!(
        f.state("atomic-rejected").await?,
        (0, 0, Some("rejected_permanent".into()), "publishing".into())
    );
    assert!(
        p.resolve(&pending, deadline()).await?.is_none(),
        "publishing with a historical receipt is not corruption or completed settlement"
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id='atomic-rejected' AND status='publishing'").execute(&f.owner).await?;
    let receipt = committed_projection(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert_eq!(
        receipt.disposition(),
        TerminalDisposition::Rejected(RejectKind::Permanent)
    );
    assert!(p.resolve(&pending, deadline()).await?.is_some());
    assert_eq!(
        f.state("atomic-rejected").await?,
        (
            0,
            0,
            Some("rejected_permanent".into()),
            "dead_letter".into()
        )
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published' WHERE message_id='atomic-rejected'").execute(&f.owner).await?;
    assert!(
        p.resolve(&pending, deadline()).await.is_err(),
        "contradictory terminal facts remain an integrity error"
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',envelope='{}',retry_after=clock_timestamp() WHERE message_id='atomic-rejected'").execute(&f.owner).await?;
    let corrupt = only(
        collect_batch(p.project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?;
    assert!(matches!(corrupt, PgProjectionOutcome::SourceCorrupt));
    assert!(
        p.resolve(&pending, deadline()).await?.is_none(),
        "source quarantine cannot complete a historical rejection"
    );
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each sequential provider fault, its durable assertions and cleanup in one scenario."
)]
async fn rejected_and_failed(f: &Fixture) -> anyhow::Result<()> {
    f.append("atomic-rejected", "orders").await?;
    let p = f
        .projection(Effect {
            gate: None,
            reject: true,
            fail: false,
        })
        .await?;
    let receipt = committed_projection(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert_eq!(
        receipt.disposition(),
        TerminalDisposition::Rejected(RejectKind::Permanent)
    );
    assert_eq!(
        f.state("atomic-rejected").await?,
        (
            0,
            0,
            Some("rejected_permanent".into()),
            "dead_letter".into()
        )
    );
    let captured:i64=sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.consumer_dead_letter WHERE message_id='atomic-rejected' AND capsule IS NOT NULL").fetch_one(&f.owner).await?;
    assert_eq!(captured, 1);
    f.append("atomic-failed", "orders").await?;
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: true,
        })
        .await?;
    assert_eq!(
        attempt_status(only(
            collect_batch(p.project_batch(
                crate::execution(crate::fixture_tenant(), 1),
                &Validator,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5)
            ))
            .await?
        )?)?,
        Status::HandlerTransient
    );
    assert_eq!(
        f.state("atomic-failed").await?,
        (0, 0, None, "pending".into())
    );
    // Keep later cases independent while retaining this failed source's original bytes.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()+interval '1 day' WHERE message_id='atomic-failed'").execute(&f.owner).await?;
    Ok(())
}
async fn unknown_rollback(f: &Fixture) -> anyhow::Result<()> {
    f.append("atomic-rollback-unknown", "orders").await?;
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: true,
        })
        .await?;
    p.inject_next_projection_fault(
        PgTransactionFault::RollbackFailedAfterAck,
        std::future::ready(()),
    )?;
    let (outcome, recovery, cleanup) = projection_attempt(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?
    .into_parts();
    assert!(cleanup.is_none());
    // The owner cannot infer rollback from this fixture's suppressed acknowledgement.
    assert_eq!(outcome.status(), Status::RollbackFailed);
    assert_eq!(
        f.state("atomic-rollback-unknown").await?,
        (0, 0, None, "publishing".into())
    );
    assert!(p.resolve(&recovery, deadline()).await?.is_none());
    // Keep later cases independent; neither the API nor the worker releases this unknown claim.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()+interval '1 day' WHERE message_id='atomic-rollback-unknown'").execute(&f.owner).await?;
    Ok(())
}
async fn unknown_commit(f: &Fixture) -> anyhow::Result<()> {
    f.append("atomic-unknown", "orders").await?;
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: false,
        })
        .await?;
    p.inject_next_projection_fault(
        PgTransactionFault::CommitUnknownAfterAck,
        std::future::ready(()),
    )?;
    let pending = uncertain_projection(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert_eq!(
        f.state("atomic-unknown").await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    reclaimed_receipts(f, &p, &pending).await?;
    assert!(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5)
        ))
        .await?
        .is_empty()
    );
    Ok(())
}
async fn reclaimed_receipts(
    f: &Fixture,
    p: &PgLocalProjection<Effect, Key>,
    pending: &PgProjectionRecovery,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 day' WHERE message_id='atomic-unknown'").execute(&f.owner).await?;
    sqlx::query("SELECT * FROM rss_transactional_messaging.reclaim_published_bodies((extract(epoch FROM clock_timestamp())*1000000)::bigint,0,1024,1048576)").execute(&f.owner).await?;
    let cold:bool=sqlx::query_scalar("SELECT payload IS NULL FROM rss_transactional_messaging.outbox WHERE message_id='atomic-unknown'").fetch_one(&f.owner).await?;
    assert!(cold);
    let original = rss_transactional_messaging::outbox::OutboxMessage::new(
        crate::execution(tenant(), 1),
        &PendingMessage::new(message("atomic-unknown", "orders")?),
    );
    assert_eq!(
        p.resolve_message(&original, deadline())
            .await?
            .map(|receipt| receipt.disposition()),
        Some(TerminalDisposition::Succeeded)
    );
    let receipt = p
        .resolve(pending, deadline())
        .await?
        .ok_or_else(|| anyhow::anyhow!("committed fact missing"))?;
    assert_eq!(receipt.disposition(), TerminalDisposition::Succeeded);
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each sequential provider fault, its durable assertions and cleanup in one scenario."
)]
async fn renewal_and_expiry(f: &Fixture) -> anyhow::Result<()> {
    f.append("atomic-renewal", "orders").await?;
    let gate = Gate::default();
    let p = f
        .projection(Effect {
            gate: Some(gate.clone()),
            reject: false,
            fail: false,
        })
        .await?;
    let task = tokio::spawn({
        let p = p.clone();
        async move {
            only(
                collect_batch(p.project_batch(
                    crate::execution(crate::fixture_tenant(), 1),
                    &Validator,
                    NonZeroUsize::MIN,
                    deadline(),
                    Duration::from_secs(5),
                ))
                .await?,
            )
        }
    });
    gate.entered.notified().await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5)
        ))
        .await?
        .is_empty()
    );
    gate.resume.notify_one();
    assert_eq!(
        committed_projection(task.await??)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        f.state("atomic-renewal").await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );

    f.append("atomic-expired", "orders").await?;
    let gate = Gate::default();
    let p = f
        .projection(Effect {
            gate: Some(gate.clone()),
            reject: false,
            fail: false,
        })
        .await?;
    let task = tokio::spawn({
        let p = p.clone();
        async move {
            only(
                collect_batch(p.project_batch(
                    crate::execution(crate::fixture_tenant(), 1),
                    &Validator,
                    NonZeroUsize::MIN,
                    deadline(),
                    Duration::from_secs(5),
                ))
                .await?,
            )
        }
    });
    gate.entered.notified().await;
    let mut blocker = f.owner.begin().await?;
    sqlx::query("SELECT seq FROM rss_transactional_messaging.outbox WHERE message_id='atomic-expired' FOR UPDATE").execute(&mut *blocker).await?;
    gate.resume.notify_one();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    blocker.commit().await?;
    assert_eq!(
        fenced_cleanup(task.await??, "atomic-expired")?,
        Status::InfrastructureTransient
    );
    assert_eq!(
        f.state("atomic-expired").await?,
        (0, 0, None, "publishing".into())
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp()+interval '1 day' WHERE message_id='atomic-expired'").execute(&f.owner).await?;
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each sequential provider fault, its durable assertions and cleanup in one scenario."
)]
async fn cancellation_and_restart(f: &Fixture) -> anyhow::Result<()> {
    f.append("atomic-cancelled", "orders").await?;
    let gate = Gate::default();
    let projection = f
        .projection(Effect {
            gate: Some(gate.clone()),
            reject: false,
            fail: false,
        })
        .await?;
    let task = tokio::spawn({
        let projection = projection.clone();
        async move {
            only(
                collect_batch(projection.project_batch(
                    crate::execution(crate::fixture_tenant(), 1),
                    &Validator,
                    NonZeroUsize::MIN,
                    deadline(),
                    Duration::from_secs(5),
                ))
                .await?,
            )
        }
    });
    gate.entered.notified().await;
    task.abort();
    assert!(task.await.is_err());
    assert_eq!(
        f.state("atomic-cancelled").await?,
        (0, 0, None, "publishing".into())
    );
    // Only the isolated fixture advances durable lease eligibility; production uses DB time.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id='atomic-cancelled'").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id='atomic-cancelled'").execute(&f.owner).await?;
    let runtime = Arc::new(
        PgRuntime::connect(f.config.clone(), Timer::new(), fence_fixture::storage()).await?,
    );
    let capture = PgRecoveryCapture::new(runtime.clone(), Arc::new(Key(1)), deadline()).await?;
    let restarted = PgLocalProjection::new(
        capture,
        group()?,
        domain()?,
        Effect {
            gate: None,
            reject: false,
            fail: false,
        },
        DeliveryBudget::new(
            Duration::from_secs(2),
            Duration::from_millis(400),
            Duration::from_millis(400),
            Duration::from_millis(400),
        )?,
        LeaseRenewalPolicy::from_ttl(Duration::from_secs(2))?,
    )?;
    assert_eq!(
        committed_projection(only(
            collect_batch(restarted.project_batch(
                crate::execution(crate::fixture_tenant(), 1),
                &Validator,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5)
            ))
            .await?
        )?)?
        .disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        f.state("atomic-cancelled").await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    runtime.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each sequential provider fault, its durable assertions and cleanup in one scenario."
)]
async fn pool_capacity(f: &Fixture) -> anyhow::Result<()> {
    let one = Arc::new(
        PgRuntime::connect(
            f.config.clone().with_pool_limits(0, 1),
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    assert!(
        Fixture::projection_on(
            one.clone(),
            Effect {
                gate: None,
                reject: false,
                fail: false
            }
        )
        .await
        .err()
        .is_some_and(|error| matches!(
            error.downcast_ref::<rss_transactional_messaging_postgres::PgError>(),
            Some(rss_transactional_messaging_postgres::PgError::InsufficientRenewalCapacity)
        )),
        "a one-connection pool cannot renew while holding an effect connection"
    );
    Fixture::append_on(&one, "single-connection", "pool-writes").await?;
    one.close().await;
    let runtime = Arc::new(
        PgRuntime::connect(
            f.config.clone().with_pool_limits(0, 2),
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    f.append("pool-first", "orders").await?;
    f.append("pool-second", "orders").await?;
    let gate = Gate::default();
    let a = Fixture::projection_on(
        runtime.clone(),
        Effect {
            gate: Some(gate.clone()),
            reject: false,
            fail: false,
        },
    )
    .await?;
    let b = Fixture::projection_on(
        runtime.clone(),
        Effect {
            gate: None,
            reject: false,
            fail: false,
        },
    )
    .await?;
    let first = tokio::spawn({
        let a = a.clone();
        async move {
            only(
                collect_batch(a.project_batch(
                    crate::execution(crate::fixture_tenant(), 1),
                    &Validator,
                    NonZeroUsize::MIN,
                    deadline(),
                    Duration::from_secs(5),
                ))
                .await?,
            )
        }
    });
    gate.entered.notified().await;
    let write = Fixture::append_on(&runtime, "pooled-producer", "pool-writes");
    tokio::pin!(write);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut write)
            .await
            .is_err()
    );
    let second = tokio::spawn(async move {
        only(
            collect_batch(b.project_batch(
                crate::execution(crate::fixture_tenant(), 1),
                &Validator,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5),
            ))
            .await?,
        )
    });
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        f.state("pool-second").await?,
        (0, 0, None, "pending".into()),
        "capacity waiting must precede durable claiming"
    );
    gate.resume.notify_one();
    write.await?;
    assert_eq!(
        committed_projection(first.await??)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        committed_projection(second.await??)?.disposition(),
        TerminalDisposition::Succeeded
    );
    runtime.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each sequential provider fault, its durable assertions and cleanup in one scenario."
)]
async fn dr_recovery(f: &Fixture) -> anyhow::Result<()> {
    // Preseed legal DR state: the tested boundary is settlement/readback, not plan authorization.
    // One member has historical local success; the other was published before local consumption.
    f.append("dr-rejected", "orders").await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published',automatic_retry_deadline=clock_timestamp()+interval '1 day' WHERE message_id='dr-rejected'").execute(&f.owner).await?;
    sqlx::query("INSERT INTO rss_transactional_messaging.dr_plans(tenant_id,operation_id,request_digest,lineage,epoch,kind,evidence) VALUES($1::uuid,'00000000-0000-0000-0000-000000002891',$2,$3,1,'broker','{}')")
        .bind(tenant().to_string()).bind([7u8;32].as_slice()).bind([2u8;16].as_slice()).execute(&f.owner).await?;
    for (ordinal, id) in [(0, "atomic-success"), (1, "dr-rejected")] {
        sqlx::query("INSERT INTO rss_transactional_messaging.dr_members(tenant_id,operation_id,ordinal,message_id,consumer_group,fingerprint,outbox_seq,status) SELECT tenant_id,'00000000-0000-0000-0000-000000002891',$2,message_id,'',fingerprint,seq,'pending' FROM rss_transactional_messaging.outbox WHERE message_id=$1")
            .bind(id).bind(ordinal).execute(&f.owner).await?;
    }
    let p = Fixture::projection_for(
        f.worker.clone(),
        after_publish::EffectWithPublication {
            fail: Arc::default(),
            dr: true,
        },
        domain()?,
        group()?,
    )
    .await?;
    f.worker
        .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    let error = match p
        .project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        )
        .await
    {
        Err(PgError::Outbox(error)) => error,
        _ => anyhow::bail!("expected unknown DR claim"),
    };
    assert!(error.recovery().is_none());
    let goal = error
        .attempt()
        .error()
        .messages()
        .first()
        .ok_or_else(|| anyhow::anyhow!("DR claim must retain original source"))?
        .clone();
    assert_eq!(goal.id.as_str(), "atomic-success");
    assert!(
        p.resolve_message(&goal, deadline()).await?.is_none(),
        "historical ordinary receipt cannot confirm an unacknowledged DR claim"
    );
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET lease_until=retry_after WHERE message_id='atomic-success' AND status='publishing'")
        .execute(&f.owner).await?;
    p.inject_next_projection_fault(PgTransactionFault::CommitPending, std::future::ready(()))?;
    let pending = uncertain_projection(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert_eq!(
        f.state("atomic-success").await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    assert!(
        p.resolve(&pending, deadline()).await?.is_none(),
        "historical source and Inbox success cannot prove a new DR member completed"
    );
    // Make this exact member eligible inside the frozen sweep, regardless of how long
    // the deliberately unacknowledged effect transaction took to time out.
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET lease_until=retry_after WHERE message_id='atomic-success' AND status='publishing'").execute(&f.owner).await?;
    assert_eq!(
        committed_projection(only(
            collect_batch(p.project_batch(
                crate::execution(crate::fixture_tenant(), 1),
                &Validator,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5)
            ))
            .await?
        )?)?
        .disposition(),
        TerminalDisposition::Succeeded
    );
    assert!(p.resolve(&pending, deadline()).await?.is_some());
    assert_eq!(
        p.resolve_message(&goal, deadline())
            .await?
            .ok_or_else(|| anyhow::anyhow!("DR goal receipt missing"))?
            .disposition(),
        TerminalDisposition::Succeeded
    );
    let matched: bool = sqlx::query_scalar("SELECT d.status='completed' AND d.projected_group=i.consumer_group AND d.fingerprint=i.fingerprint AND o.status='published' AND o.projected_group=i.consumer_group FROM rss_transactional_messaging.dr_members d JOIN rss_transactional_messaging.outbox o ON o.tenant_id=d.tenant_id AND o.seq=d.outbox_seq JOIN rss_transactional_messaging.inbox i ON i.tenant_id=d.tenant_id AND i.message_id=d.message_id AND i.consumer_group='projection' WHERE d.tenant_id=$1::uuid AND d.operation_id='00000000-0000-0000-0000-000000002891' AND d.message_id='atomic-success'")
        .bind(tenant().to_string()).fetch_one(&f.owner).await?;
    assert!(matched);
    let dependent: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM public.effect_b WHERE id='dr:atomic-success')",
    )
    .fetch_one(&f.owner)
    .await?;
    assert!(dependent);

    let p = f
        .projection(Effect {
            gate: None,
            reject: true,
            fail: false,
        })
        .await?;
    p.inject_next_projection_fault(
        PgTransactionFault::CommitUnknownAfterAck,
        std::future::ready(()),
    )?;
    let pending = uncertain_projection(only(
        collect_batch(p.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert_eq!(
        f.state("dr-rejected").await?,
        (0, 0, Some("rejected_permanent".into()), "published".into())
    );
    let receipt = p
        .resolve(&pending, deadline())
        .await?
        .ok_or_else(|| anyhow::anyhow!("DR rejection receipt missing"))?;
    assert_eq!(
        receipt.disposition(),
        TerminalDisposition::Rejected(RejectKind::Permanent)
    );
    let state: String = sqlx::query_scalar(
        "SELECT status FROM rss_transactional_messaging.dr_members WHERE message_id='dr-rejected'",
    )
    .fetch_one(&f.owner)
    .await?;
    assert_eq!(state, "blocked");
    let isolated_goal = rss_transactional_messaging::outbox::OutboxMessage::new(
        execution(tenant(), 1),
        &PendingMessage::new(message("dr-rejected", "orders")?),
    );
    assert!(!p.source_isolated(&isolated_goal, deadline()).await?);
    // A new attempt sees the historical Inbox rejection but loses its settlement ACK.
    // The next scan expires that member without performing local settlement.
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET status='pending',block_reason=NULL WHERE message_id='dr-rejected'").execute(&f.owner).await?;
    p.inject_next_projection_fault(PgTransactionFault::CommitPending, std::future::ready(()))?;
    let pending = uncertain_projection(only(
        collect_batch(p.project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 second' WHERE message_id='dr-rejected'").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET lease_until=retry_after WHERE message_id='dr-rejected' AND status='publishing'").execute(&f.owner).await?;
    assert!(
        collect_batch(p.project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5)
        ))
        .await?
        .is_empty()
    );
    let expired: bool=sqlx::query_scalar("SELECT status='blocked' AND block_reason='deadline_expired' FROM rss_transactional_messaging.dr_members WHERE message_id='dr-rejected'").fetch_one(&f.owner).await?;
    assert!(expired);
    assert!(p.resolve(&pending, deadline()).await?.is_none());
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()+interval '1 hour' WHERE message_id='dr-rejected'").execute(&f.owner).await?;
    // Reopen this exact fixture member with its historical Inbox rejection, then damage the source.
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET status='pending',block_reason=NULL WHERE message_id='dr-rejected'").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET envelope='{}' WHERE message_id='dr-rejected'").execute(&f.owner).await?;
    let item = only(
        collect_batch(p.project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?;
    assert!(matches!(item, PgProjectionOutcome::SourceCorrupt));
    let reason: String = sqlx::query_scalar("SELECT block_reason FROM rss_transactional_messaging.dr_members WHERE message_id='dr-rejected' AND status='blocked'").fetch_one(&f.owner).await?;
    assert!(p.source_isolated(&isolated_goal, deadline()).await?);
    assert_eq!(reason, "source_corrupt");
    assert_eq!(f.state("dr-rejected").await?.3, "published");
    assert!(p.resolve(&pending, deadline()).await?.is_none());
    Ok(())
}

async fn drifted_dr_output(f: &Fixture) -> anyhow::Result<()> {
    let ddl: String = sqlx::query_scalar("SELECT pg_get_functiondef('rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid)'::regprocedure)").fetch_one(&f.owner).await?;
    let changed = ddl.replacen("block_reason text", "wrong_reason text", 1);
    assert_ne!(changed, ddl);
    let mut tx = f.owner.begin().await?;
    sqlx::raw_sql("ALTER FUNCTION rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid) RENAME TO saved_dr_status").execute(&mut *tx).await?;
    // SQL safety: the fixture owner reads its installed DDL and substitutes one fixed output name.
    sqlx::raw_sql(sqlx::AssertSqlSafe(changed))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql("ALTER FUNCTION rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid) OWNER TO rss_tmsg_relay;
        REVOKE ALL ON FUNCTION rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid) TO projection_worker").execute(&mut *tx).await?;
    tx.commit().await?;
    let admitted =
        PgRuntime::connect(f.config.clone(), Timer::new(), fence_fixture::storage()).await;
    sqlx::raw_sql("DROP FUNCTION rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid);
        ALTER FUNCTION rss_transactional_messaging.saved_dr_status(uuid,bigint,uuid) RENAME TO local_projection_dr_status").execute(&f.owner).await?;
    assert!(matches!(
        admitted,
        Err(PgError::IncompatibleStorageContract(
            PgStorageContractFailure::Functions
        ))
    ));
    Ok(())
}

fn only(mut batch: Vec<PgProjectionItem>) -> Result<PgProjectionOutcome, PgError> {
    assert_eq!(batch.len(), 1, "expected one admitted source");
    batch.remove(0).into_outcome()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_partition_head_scale() -> anyhow::Result<()> {
    scale_experiment(scale::full_drain).await
}

#[tokio::test]
async fn outbox_partition_head_plans() -> anyhow::Result<()> {
    Box::pin(run(false, None, scale::head_plans)).await
}

#[tokio::test]
async fn outbox_partition_head_scale_profile() -> anyhow::Result<()> {
    scale_experiment(scale::profile_populations).await
}

#[tokio::test]
async fn outbox_partition_head_scale_sparse_due() -> anyhow::Result<()> {
    scale_experiment(scale::sparse_due).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_partition_head_scale_long_prefix() -> anyhow::Result<()> {
    scale_experiment(async |f| claim_progress::run(f, 10_000).await).await
}

async fn scale_experiment(
    scenario: impl AsyncFnOnce(&Fixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(1200),
        Box::pin(run(false, None, scenario)),
    )
    .await?
}

#[allow(clippy::expect_used)] // reason: explicit fixture coordinates are validated before exercising the provider.
fn execution(
    tenant: rss_request_context::TenantId,
    epoch: i64,
) -> rss_transactional_messaging::fence::ExecutionBinding {
    use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
    ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).expect("fixture storage"),
        tenant,
        Epoch::new(epoch).expect("fixture epoch"),
    )
}

#[allow(clippy::expect_used)] // reason: independently selected fixture tenant, not envelope authority.
fn fixture_tenant() -> rss_request_context::TenantId {
    tenant()
}

async fn mismatched_execution_preserves_valid_source(f: &Fixture) -> anyhow::Result<()> {
    use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
    struct Wrong(ExecutionBinding);
    impl IngressValidator<Vec<u8>> for Wrong {
        fn validate(
            &self,
            c: IngressChallenge<'_, Vec<u8>>,
        ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
            Ok(c.verified(self.0))
        }
    }
    let original = execution(tenant(), 1);
    let wrong = [
        execution(tenant(), 2),
        execution(
            rss_request_context::TenantId::parse("22222222-2222-2222-2222-222222222222")?,
            1,
        ),
        ExecutionBinding::new(
            StorageIdentity::new([3; 16], [2; 16])?,
            tenant(),
            Epoch::new(1)?,
        ),
        ExecutionBinding::new(
            StorageIdentity::new([1; 16], [3; 16])?,
            tenant(),
            Epoch::new(1)?,
        ),
    ];
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: false,
        })
        .await?;
    for (index, scope) in wrong.into_iter().enumerate() {
        let id = format!("execution-mismatch-{index}");
        f.append(&id, "orders").await?;
        let items = collect_batch(p.project_batch(
            original,
            &Wrong(scope),
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?;
        assert_eq!(items.len(), 1);
        let item = items
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing result"))?;
        assert!(
            matches!(item.into_outcome(), Err(error) if error.kind() == rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost)
        );
        assert_eq!(f.state(&id).await?, (0, 0, None, "publishing".into()));
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id=$1").bind(&id).execute(&f.owner).await?;
        let _ = only(
            collect_batch(p.project_batch(
                original,
                &Validator,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5),
            ))
            .await?,
        )?;
        assert_eq!(
            f.state(&id).await?,
            (1, 1, Some("succeeded".into()), "published".into())
        );
    }
    Ok(())
}

async fn cleanup_retains_original(f: &Fixture) -> anyhow::Result<()> {
    f.append("cleanup-failed", "orders").await?;
    sqlx::raw_sql("CREATE FUNCTION public.reject_projection_cleanup() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'cleanup fixture' USING ERRCODE='23514'; END $$; CREATE TRIGGER reject_projection_cleanup BEFORE UPDATE OF status ON rss_transactional_messaging.outbox FOR EACH ROW WHEN (OLD.message_id='cleanup-failed' AND NEW.status='pending') EXECUTE FUNCTION public.reject_projection_cleanup()")
        .execute(&f.owner).await?;
    let projection = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: true,
        })
        .await?;
    let (outcome, recovery, cleanup) = projection_attempt(only(
        collect_batch(projection.project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?
    .into_parts();
    assert_eq!(outcome.status(), Status::HandlerTransient);
    let cleanup = cleanup.ok_or_else(|| anyhow::anyhow!("missing cleanup failure"))?;
    assert!(cleanup.as_attempt().fold(
        |_| false,
        |_| false,
        |_| true,
        |_| false,
        |_| false,
        |_| false
    ));
    assert_eq!(cleanup.error().messages()[0].id.as_str(), "cleanup-failed");
    assert!(projection.resolve(&recovery, deadline()).await?.is_none());
    assert_eq!(
        f.state("cleanup-failed").await?,
        (0, 0, None, "publishing".into())
    );
    sqlx::raw_sql("DROP TRIGGER reject_projection_cleanup ON rss_transactional_messaging.outbox; DROP FUNCTION public.reject_projection_cleanup(); UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()+interval '1 day' WHERE message_id='cleanup-failed'").execute(&f.owner).await?;
    Ok(())
}
