//! A confirmed broker receipt retains its original database lease across allocator contention.
use super::*;
use rss_transactional_messaging::error::MessagingErrorKind;

pub(super) async fn run(
    runtime: Arc<PgRuntime>,
    raw: &PgPool,
    owner: &PgPool,
) -> anyhow::Result<()> {
    // Sequence visibility survives rollback and witnesses that real settlement reached UPDATE.
    sqlx::raw_sql("CREATE SEQUENCE public.settle_seen; CREATE FUNCTION public.observe_confirmed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN PERFORM nextval('public.settle_seen');
        IF NEW.message_id='confirmed-OtherLock' THEN RAISE EXCEPTION 'fixture busy' USING ERRCODE='55P03',CONSTRAINT='other_lock'; END IF;
        RETURN NEW; END $$;
        CREATE TRIGGER observe_confirmed BEFORE UPDATE OF status ON rss_transactional_messaging.outbox
        FOR EACH ROW WHEN (OLD.domain='confirmed-relay' AND NEW.status='published') EXECUTE FUNCTION public.observe_confirmed()")
        .execute(owner).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("confirmed-relay")?,
        outbox_budget(Duration::from_secs(30)),
    )?;
    for mode in [
        Mode::Release,
        Mode::Expiry,
        Mode::Deadline,
        Mode::RollbackFailed,
        Mode::OtherLock,
        Mode::UnknownCommit,
    ] {
        scenario(&runtime, &store, raw, owner, mode).await?;
    }
    claim_outcomes(runtime.clone(), raw, owner).await?;
    takeover(&store, raw, owner).await?;
    runtime_readback(runtime, raw).await?;
    sqlx::raw_sql("DROP TRIGGER observe_confirmed ON rss_transactional_messaging.outbox; DROP FUNCTION public.observe_confirmed(); DROP SEQUENCE public.settle_seen").execute(owner).await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Release,
    Expiry,
    Deadline,
    RollbackFailed,
    OtherLock,
    UnknownCommit,
}

async fn claimed(
    store: &PgOutboxStore<()>,
    raw: &PgPool,
    name: &str,
) -> anyhow::Result<PgOutboxClaim> {
    let message = ordered(name, "confirmed-relay", name);
    let tenant = message.metadata().tenant_id();
    let mut seed = sql_tx(raw, tenant).await?;
    sql_prepare(&mut seed, serde_json::json!([["confirmed-relay", name]])).await?;
    sql_append(&mut seed, &message).await?;
    seed.commit().await?;
    let claim = store
        .claim_partition_heads(crate::execution(tenant, 1), NonZeroUsize::MIN, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .expect("fresh claim");
    assert_eq!(
        PgOutboxStore::<()>::message(&claim).message_id().as_str(),
        name
    );
    Ok(claim)
}

async fn wait_for_attempt(owner: &PgPool) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if sqlx::query_scalar::<_, bool>("SELECT is_called FROM public.settle_seen")
                .fetch_one(owner)
                .await?
            {
                return anyhow::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep fault injection, lock release and original settlement readback in one bounded scenario."
)]
async fn scenario(
    runtime: &PgRuntime,
    store: &PgOutboxStore<()>,
    raw: &PgPool,
    owner: &PgPool,
    mode: Mode,
) -> anyhow::Result<()> {
    let name = format!("confirmed-{mode:?}");
    let tenant = message(&name).metadata().tenant_id();
    let claim = claimed(store, raw, &name).await?;
    let mut writer = sql_tx(raw, tenant).await?;
    if mode != Mode::UnknownCommit {
        sql_prepare(&mut writer, serde_json::json!([["confirmed-relay", name]])).await?;
    }
    if mode == Mode::UnknownCommit {
        runtime.inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    }
    sqlx::query("SELECT setval('public.settle_seen',1,false)")
        .execute(owner)
        .await?;
    if mode == Mode::RollbackFailed {
        runtime.inject_next_transaction_fault(PgTransactionFault::RollbackFailedAfterAck);
    }
    let budget = if mode == Mode::Deadline {
        OperationDeadline::from_remaining(Duration::from_millis(150))
    } else {
        deadline()
    };
    let recovery = store.settlement_recovery(&claim, OutboxDisposition::Published);
    let operation = store.settle(claim, OutboxSettlement::Published(()), budget);
    let result = match mode {
        Mode::Release | Mode::Expiry => {
            let release = async {
                wait_for_attempt(owner).await?;
                if mode == Mode::Expiry {
                    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id=$1")
                        .bind(&name).execute(owner).await?;
                }
                writer.commit().await?;
                anyhow::Ok(())
            };
            let (result, released) = tokio::join!(operation, release);
            released?;
            result
        }
        _ => {
            let result = operation.await;
            writer.rollback().await?;
            result
        }
    };
    let (certainty, kind) = result.fold(
        |()| ("committed", None),
        |e| ("not_started", Some(e.kind())),
        |e| ("rolled_back", Some(e.kind())),
        |e| ("rollback_failed", Some(e.kind())),
        |e| ("commit_unknown", Some(e.kind())),
        |e| ("fenced", Some(e.kind())),
    );
    let expected = match mode {
        Mode::Release => "committed",
        Mode::Expiry => "fenced",
        Mode::UnknownCommit => "commit_unknown",
        Mode::RollbackFailed => "rollback_failed",
        Mode::OtherLock | Mode::Deadline => "rolled_back",
    };
    assert_eq!(certainty, expected);
    let recovered = store
        .resolve_settlement(&recovery, deadline())
        .await
        .into_result()?;
    assert_eq!(
        recovered,
        matches!(mode, Mode::Release | Mode::UnknownCommit).then_some(OutboxDisposition::Published)
    );
    assert_result(owner, &name, mode, kind).await
}

async fn assert_result(
    owner: &PgPool,
    name: &str,
    mode: Mode,
    kind: Option<MessagingErrorKind>,
) -> anyhow::Result<()> {
    let expected = match mode {
        Mode::Release => None,
        Mode::Expiry => Some(MessagingErrorKind::OwnershipLost),
        Mode::Deadline => Some(MessagingErrorKind::DeadlineElapsed),
        Mode::RollbackFailed | Mode::OtherLock | Mode::UnknownCommit => {
            Some(MessagingErrorKind::Transient)
        }
    };
    assert_eq!(kind, expected);
    let status: String = sqlx::query_scalar(
        "SELECT status FROM rss_transactional_messaging.outbox WHERE message_id=$1",
    )
    .bind(name)
    .fetch_one(owner)
    .await?;
    assert_eq!(
        status,
        if matches!(mode, Mode::Release | Mode::UnknownCommit) {
            "published"
        } else {
            "publishing"
        }
    );
    if matches!(
        mode,
        Mode::OtherLock | Mode::UnknownCommit | Mode::RollbackFailed
    ) {
        let attempts: i64 = sqlx::query_scalar(
            "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.settle_seen",
        )
        .fetch_one(owner)
        .await?;
        assert_eq!(attempts, 1);
    }
    // Isolate the next scenario from this deliberately expired retained claim.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='resolved',lease_token=NULL,lease_until=NULL WHERE message_id=$1 AND status='publishing'").bind(name).execute(owner).await?;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "Keep each unknown claim outcome beside its durable state and original identity assertions."
)]
async fn claim_outcomes(
    runtime: Arc<PgRuntime>,
    raw: &PgPool,
    owner: &PgPool,
) -> anyhow::Result<()> {
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("claim-outcomes")?,
        outbox_budget(Duration::from_secs(30)),
    )?;
    sqlx::raw_sql("CREATE FUNCTION public.reject_claim_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.message_id='claim-rollback' THEN RAISE EXCEPTION 'fixture rejection' USING ERRCODE='23514'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_claim_fixture BEFORE UPDATE OF status ON rss_transactional_messaging.outbox FOR EACH ROW WHEN (OLD.domain='claim-outcomes' AND NEW.status='publishing') EXECUTE FUNCTION public.reject_claim_fixture()")
        .execute(owner).await?;
    for (id, fault, expected) in [
        (
            "claim-unknown",
            PgTransactionFault::CommitUnknownAfterAck,
            "commit_unknown",
        ),
        (
            "claim-rollback",
            PgTransactionFault::RollbackFailedAfterAck,
            "rollback_failed",
        ),
    ] {
        let message = ordered(id, "claim-outcomes", id);
        let execution = crate::execution(message.metadata().tenant_id(), 1);
        let fingerprint = rss_transactional_messaging::message::MessageFingerprint::of(&message);
        let mut seed = sql_tx(raw, execution.tenant()).await?;
        sql_prepare(&mut seed, serde_json::json!([["claim-outcomes", id]])).await?;
        sql_append(&mut seed, &message).await?;
        seed.commit().await?;
        runtime.inject_next_transaction_fault(fault);
        let result = store
            .claim_partition_heads(execution, NonZeroUsize::MIN, deadline())
            .await;
        let (certainty, failure) = result.fold(
            |_| panic!("uncertain claim exported execution authority"),
            |e| ("not_started", e),
            |e| ("rolled_back", e),
            |e| ("rollback_failed", e),
            |e| ("commit_unknown", e),
            |e| ("fenced", e),
        );
        assert_eq!(certainty, expected);
        if id == "claim-unknown" {
            assert_eq!(failure.messages().len(), 1);
            let original = &failure.messages()[0];
            assert_eq!(original.binding, execution);
            assert_eq!(original.id.as_str(), id);
            assert_eq!(original.fingerprint, fingerprint);
        }
        let status: String = sqlx::query_scalar(
            "SELECT status FROM rss_transactional_messaging.outbox WHERE message_id=$1",
        )
        .bind(id)
        .fetch_one(owner)
        .await?;
        assert_eq!(
            status,
            if id == "claim-unknown" {
                "publishing"
            } else {
                "pending"
            }
        );
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='resolved',lease_token=NULL,lease_until=NULL WHERE message_id=$1").bind(id).execute(owner).await?;
    }
    sqlx::raw_sql("DROP TRIGGER reject_claim_fixture ON rss_transactional_messaging.outbox; DROP FUNCTION public.reject_claim_fixture()").execute(owner).await?;
    Ok(())
}

async fn runtime_readback(runtime: Arc<PgRuntime>, raw: &PgPool) -> anyhow::Result<()> {
    use rss_transactional_messaging::observability::{
        TransactionalMessagingEmitter, TransactionalMessagingObservation,
    };
    use rss_transactional_messaging::transport::{PublishOutcome, Publisher};
    use rss_transactional_messaging_runtime::relay::{
        RelayFailureKind, RelayOperation, relay_once,
    };
    struct Published(Arc<PgRuntime>);
    impl Publisher<Vec<u8>> for Published {
        type Receipt = ();
        async fn publish(
            &self,
            _: &MessageEnvelope<Vec<u8>>,
            _: OperationDeadline,
        ) -> PublishOutcome<()> {
            // The only next operation is this message's settlement; claim and renewal already ended.
            self.0
                .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
            PublishOutcome::Confirmed(())
        }
    }
    struct Quiet;
    impl TransactionalMessagingEmitter for Quiet {
        fn emit(&self, _: TransactionalMessagingObservation) {}
    }
    let message = ordered("relay-unknown", "runtime-recovery", "relay-unknown");
    let binding = crate::execution(message.metadata().tenant_id(), 1);
    let mut seed = sql_tx(raw, binding.tenant()).await?;
    sql_prepare(
        &mut seed,
        serde_json::json!([["runtime-recovery", "relay-unknown"]]),
    )
    .await?;
    sql_append(&mut seed, &message).await?;
    seed.commit().await?;
    let store = PgOutboxStore::new(
        runtime.clone(),
        MessagingDomain::parse("runtime-recovery")?,
        outbox_budget(Duration::from_secs(30)),
    )?;
    let failures = relay_once(
        binding,
        &store,
        &Published(runtime),
        &Timer::new(),
        &Quiet,
        NonZeroUsize::MIN,
    )
    .await
    .expect_err("lost settlement ACK");
    assert_eq!(failures.failures().len(), 1);
    let failure = &failures.failures()[0];
    assert_eq!(
        failure.operation(),
        RelayOperation::Settlement(OutboxDisposition::Published)
    );
    let RelayFailureKind::Transaction(attempt) = failure.outcome() else {
        anyhow::bail!("missing provider outcome")
    };
    assert!(attempt.as_attempt().fold(
        |_| false,
        |_| false,
        |_| false,
        |_| false,
        |_| true,
        |_| false
    ));
    assert_eq!(
        failure.evidence().messages()[0].id.as_str(),
        "relay-unknown"
    );
    let recovery = failure
        .recovery()
        .ok_or_else(|| anyhow::anyhow!("missing original recovery token"))?;
    assert_eq!(
        store
            .resolve_settlement(recovery, deadline())
            .await
            .into_result()?,
        Some(OutboxDisposition::Published)
    );
    Ok(())
}

async fn takeover(store: &PgOutboxStore<()>, raw: &PgPool, owner: &PgPool) -> anyhow::Result<()> {
    for disposition in [OutboxDisposition::Published, OutboxDisposition::DeadLetter] {
        let name = format!("takeover-{disposition:?}");
        let old = claimed(store, raw, &name).await?;
        let old_recovery = store.settlement_recovery(&old, disposition);
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id=$1")
            .bind(&name).execute(owner).await?;
        let new = store
            .claim_partition_heads(
                crate::execution(message(&name).metadata().tenant_id(), 1),
                NonZeroUsize::MIN,
                deadline(),
            )
            .await
            .into_result()?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("replacement claim"))?;
        let new_recovery = store.settlement_recovery(&new, disposition);
        let settlement = || match disposition {
            OutboxDisposition::Published => OutboxSettlement::Published(()),
            _ => OutboxSettlement::DeadLetter,
        };
        assert!(store.settle(old, settlement(), deadline()).await.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true
        ));
        store
            .settle(new, settlement(), deadline())
            .await
            .into_result()?;
        assert_eq!(
            store
                .resolve_settlement(&old_recovery, deadline())
                .await
                .into_result()?,
            None
        );
        assert_eq!(
            store
                .resolve_settlement(&new_recovery, deadline())
                .await
                .into_result()?,
            Some(disposition)
        );
    }
    Ok(())
}
