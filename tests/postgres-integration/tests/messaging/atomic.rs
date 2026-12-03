use super::*;
use crate::{db::*, effect::Write};
use rss_transactional_messaging::{
    message::MessageEnvelope, observability::TransactionalMessagingTransactionStatus as Status,
    policy::OperationDeadline, transaction::*,
};
use tokio::sync::Notify;

#[derive(Default)]
struct Gate {
    entered: Notify,
    resume: Notify,
}
impl Gate {
    async fn pause(&self) {
        self.entered.notify_one();
        self.resume.notified().await;
    }
}
async fn at_gate(
    gate: &Gate,
    operation: impl Future<Output = Result<(String, PgProjectionAttempt)>>,
    observe: impl Future<Output = Result<()>>,
) -> Result<PgProjectionAttempt> {
    tokio::pin!(operation);
    tokio::select! {
        result = &mut operation => {
            let (_, attempt) = result?;
            anyhow::bail!("projection finished before reaching gate: {:?}", attempt.into_parts().0.status())
        }
        reached = tokio::time::timeout(Duration::from_secs(10), gate.entered.notified()) => {
            reached.context("effect did not reach gate")?;
        }
    }
    let ((_, attempt), ()) = tokio::try_join!(operation, observe)?;
    Ok(attempt)
}
enum Stage {
    Apply,
    AfterPublish,
}
struct Paused {
    gate: Arc<Gate>,
    stage: Stage,
}
impl PgConsumerEffect<Vec<u8>> for Paused {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        m: &MessageEnvelope<Vec<u8>>,
        cutoff: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        let result = Write(TerminalDisposition::Succeeded)
            .apply(tx, m, cutoff)
            .await?;
        if matches!(self.stage, Stage::Apply) {
            self.gate.pause().await;
        }
        Ok(result)
    }
    async fn after_local_publish(
        &self,
        tx: &mut PgTransaction<'_>,
        m: &MessageEnvelope<Vec<u8>>,
    ) -> Result<(), PgError> {
        if matches!(self.stage, Stage::AfterPublish) {
            let mut id = m.id().as_str();
            tx.with_connection_context(&mut id,|id,c|Box::pin(async move {
                sqlx::query("SELECT 1 FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id)
                    WHERE o.message_id=$1 AND o.status='published' AND i.disposition='succeeded' AND o.projected_group=i.consumer_group AND o.fingerprint=i.fingerprint")
                   .bind(*id).fetch_one(c).await?;
                Ok(())
            })).await?;
            self.gate.pause().await;
            return Err(sqlx::Error::Protocol("dependent write failed".into()).into());
        }
        Ok(())
    }
}
async fn state(db: &Db, id: &str) -> Result<(i64, Option<String>, String)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM public.effects WHERE id=$1),
        (SELECT disposition FROM rss_transactional_messaging.inbox WHERE message_id=$1),status FROM rss_transactional_messaging.outbox WHERE message_id=$1")
        .bind(id).fetch_one(&db.owner).await?)
}

#[tokio::test]
async fn staged_terminal_writes_rollback_together_and_rejection_uses_savepoint() -> Result<()> {
    run(Encoding::Utf8, rollback_and_reject).await
}

async fn rollback_and_reject(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    effect::table(&db.owner).await?;
    seed(db, "callback", None, bound).await?;
    let gate = Arc::new(Gate::default());
    let p = projection(
        db,
        bound,
        Paused {
            gate: gate.clone(),
            stage: Stage::AfterPublish,
        },
    )
    .await?;
    let observe = async {
        assert_eq!(state(db, "callback").await?, (0, None, "publishing".into()));
        gate.resume.notify_one();
        Ok::<_, anyhow::Error>(())
    };
    let attempt = at_gate(&gate, one(&p, bound), observe).await?;
    let (outcome, _, cleanup) = attempt.into_parts();
    assert_eq!(outcome.status(), Status::InfrastructureTransient);
    assert!(cleanup.is_none());
    assert_eq!(state(db, "callback").await?, (0, None, "pending".into()));
    reject_after_retry(db, bound).await
}

async fn reject_after_retry(db: &Db, bound: ExecutionBinding) -> Result<()> {
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp() WHERE message_id='callback'").execute(&db.owner).await?;
    let rejected = projection(
        db,
        bound,
        Write(TerminalDisposition::Rejected(RejectKind::Permanent)),
    )
    .await?;
    assert_eq!(
        one(&rejected, bound).await?.1.into_parts().0.status(),
        Status::Committed
    );
    assert_eq!(
        state(db, "callback").await?,
        (0, Some("rejected_permanent".into()), "dead_letter".into())
    );
    let captured:i64=sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.consumer_dead_letter WHERE message_id='callback' AND capsule IS NOT NULL").fetch_one(&db.owner).await?;
    assert_eq!(captured, 1);
    Ok(())
}

async fn leases(db: &Db, id: &str) -> Result<(i64, i64)> {
    Ok(sqlx::query_as("SELECT (extract(epoch FROM o.lease_until)*1000000)::bigint,(extract(epoch FROM i.lease_until)*1000000)::bigint
        FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id) WHERE o.message_id=$1").bind(id).fetch_one(&db.owner).await?)
}
const EXPIRE_OUTBOX: &str = "UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id=$1";
const EXPIRE_INBOX: &str = "UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id=$1";

#[tokio::test]
async fn in_flight_effect_renews_both_leases() -> Result<()> {
    run(Encoding::Utf8, async |db| {
        observe_lease(db, None, Status::Committed).await
    })
    .await
}

#[tokio::test]
async fn expired_source_rolls_back_terminal_writes() -> Result<()> {
    run(Encoding::Utf8, async |db| {
        observe_lease(db, Some(EXPIRE_OUTBOX), Status::InfrastructureTransient).await
    })
    .await
}

#[tokio::test]
async fn expired_inbox_fences_the_in_flight_effect() -> Result<()> {
    run(Encoding::Utf8, async |db| {
        observe_lease(db, Some(EXPIRE_INBOX), Status::Fenced).await
    })
    .await
}

async fn observe_lease(db: &Db, expiry: Option<&'static str>, expected: Status) -> Result<()> {
    let bound = binding(1)?;
    let id = "in-flight";
    effect::table(&db.owner).await?;
    seed(db, id, None, bound).await?;
    let gate = Arc::new(Gate::default());
    let p = projection(
        db,
        bound,
        Paused {
            gate: gate.clone(),
            stage: Stage::Apply,
        },
    )
    .await?;
    let observe = async {
        if let Some(query) = expiry {
            sqlx::query(query).bind(id).execute(&db.owner).await?;
        } else {
            let prior = leases(db, id).await?;
            tokio::time::timeout(Duration::from_secs(8), async {
                loop {
                    let now = leases(db, id).await?;
                    if now.0 > prior.0 && now.1 > prior.1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        gate.resume.notify_one();
        Ok::<_, anyhow::Error>(())
    };
    let attempt = at_gate(&gate, one(&p, bound), observe).await?;
    let status = attempt.into_parts().0.status();
    assert_eq!(status, expected);
    if expiry.is_some() {
        assert_eq!(state(db, id).await?, (0, None, "publishing".into()));
    } else {
        assert_eq!(
            state(db, id).await?,
            (1, Some("succeeded".into()), "published".into())
        );
    }
    Ok(())
}

#[tokio::test]
async fn pending_commit_requires_fresh_ownership_before_effect_replay() -> Result<()> {
    run(Encoding::Utf8, pending_commit).await
}

async fn pending_commit(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    let id = "pending-commit";
    effect::table(&db.owner).await?;
    seed(db, id, None, bound).await?;
    let p = projection(db, bound, Write(TerminalDisposition::Succeeded)).await?;
    p.inject_next_projection_fault(PgTransactionFault::CommitPending, async {})?;
    let (_, attempt) = one_with_budget(&p, bound, Duration::from_secs(1)).await?;
    let (outcome, original, cleanup) = attempt.into_parts();
    assert_eq!(outcome.status(), Status::CommitUnknown);
    assert!(cleanup.is_none());
    assert!(p.resolve(&original, deadline()?).await?.is_none());
    assert_eq!(state(db, id).await?, (0, None, "publishing".into()));
    assert_live_claim_blocks_replay(db, id, &p, bound).await?;
    replay_after_expiry(db, id, &p, bound).await
}

async fn replay_after_expiry(
    db: &Db,
    id: &str,
    p: &PgLocalProjection<Write, EphemeralKey>,
    bound: ExecutionBinding,
) -> Result<()> {
    let mut tx = db.owner.begin().await?;
    for query in [EXPIRE_OUTBOX, EXPIRE_INBOX] {
        sqlx::query(query).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    assert_eq!(
        one(p, bound).await?.1.into_parts().0.status(),
        Status::Committed
    );
    assert_eq!(
        state(db, id).await?,
        (1, Some("succeeded".into()), "published".into())
    );
    Ok(())
}

async fn assert_live_claim_blocks_replay<H: PgConsumerEffect<Vec<u8>>>(
    db: &Db,
    id: &str,
    p: &PgLocalProjection<H, EphemeralKey>,
    bound: ExecutionBinding,
) -> Result<()> {
    let live:bool = sqlx::query_scalar("SELECT o.lease_until > clock_timestamp() AND i.lease_until > clock_timestamp()
        FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id) WHERE o.message_id=$1")
        .bind(id).fetch_one(&db.owner).await?;
    assert!(live);
    let validator = effect::Bound(bound);
    let stream = p
        .project_batch(
            bound,
            &validator,
            NonZeroUsize::MIN,
            deadline()?,
            Duration::from_secs(1),
        )
        .await?;
    tokio::pin!(stream);
    assert!(stream.next().await.is_none());
    Ok(())
}

struct FailAfterWrite;
impl PgConsumerEffect<Vec<u8>> for FailAfterWrite {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        m: &MessageEnvelope<Vec<u8>>,
        cutoff: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        Write(TerminalDisposition::Succeeded)
            .apply(tx, m, cutoff)
            .await?;
        Err(PgConsumerEffectFailure::infrastructure(
            sqlx::Error::Protocol("fixture effect rolled back".into()),
        ))
    }
}

#[tokio::test]
async fn rollback_ack_loss_preserves_original_ownership() -> Result<()> {
    run(Encoding::Utf8, async |db| {
        let bound = binding(1)?;
        effect::table(&db.owner).await?;
        seed(db, "rollback-ack", None, bound).await?;
        let p = projection(db, bound, FailAfterWrite).await?;
        p.inject_next_projection_fault(PgTransactionFault::RollbackFailedAfterAck, async {})?;
        retained_after_failure(db, "rollback-ack", &p, bound, Status::RollbackFailed).await?;
        let fresh = projection(db, bound, Write(TerminalDisposition::Succeeded)).await?;
        replay_after_expiry(db, "rollback-ack", &fresh, bound).await
    })
    .await
}
#[tokio::test]
async fn settlement_permission_denial_preserves_original_ownership() -> Result<()> {
    run(Encoding::Utf8,async |db| {
        let bound=binding(1)?;
        effect::table(&db.owner).await?;
        seed(db,"permission",None,bound).await?;
        let p=projection(db,bound,Write(TerminalDisposition::Succeeded)).await?;
        sqlx::raw_sql("REVOKE EXECUTE ON FUNCTION rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) FROM r5_consumer").execute(&db.owner).await?;
        retained_after_failure(db,"permission",&p,bound,Status::PermissionDenied).await?;
        sqlx::raw_sql("GRANT EXECUTE ON FUNCTION rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO r5_consumer").execute(&db.owner).await?;
        replay_after_expiry(db,"permission",&p,bound).await
    }).await
}
async fn retained_after_failure<H: PgConsumerEffect<Vec<u8>>>(
    db: &Db,
    id: &str,
    p: &PgLocalProjection<H, EphemeralKey>,
    bound: ExecutionBinding,
    expected: Status,
) -> Result<()> {
    let (outcome, recovery, cleanup) = one(p, bound).await?.1.into_parts();
    assert_eq!(outcome.status(), expected);
    assert!(cleanup.is_none());
    assert!(p.resolve(&recovery, deadline()?).await?.is_none());
    assert_eq!(state(db, id).await?, (0, None, "publishing".into()));
    assert_live_claim_blocks_replay(db, id, p, bound).await
}

#[tokio::test]
async fn committed_unknown_receipt_survives_body_reclamation() -> Result<()> {
    run(Encoding::Utf8, async |db| {
        use rss_transactional_messaging::outbox::{OutboxMessage, PendingMessage};
        let bound = binding(1)?;
        let id = "reclaimed";
        effect::table(&db.owner).await?;
        seed(db, id, None, bound).await?;
        let p = projection(db, bound, Write(TerminalDisposition::Succeeded)).await?;
        p.inject_next_projection_fault(PgTransactionFault::CommitUnknownAfterAck, async {})?;
        let (outcome, original, _) = one(&p, bound).await?.1.into_parts();
        assert_eq!(outcome.status(), Status::CommitUnknown);
        retire_body(db, id).await?;
        let goal = OutboxMessage::new(bound, &PendingMessage::new(message(id, TENANT, None)?));
        for receipt in [
            p.resolve(&original, deadline()?).await?,
            p.resolve_message(&goal, deadline()?).await?,
        ] {
            assert_eq!(
                receipt.context("missing reclaimed receipt")?.disposition(),
                TerminalDisposition::Succeeded
            );
        }
        Ok(())
    })
    .await
}
async fn retire_body(db: &Db, id: &str) -> Result<()> {
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 day' WHERE message_id=$1").bind(id).execute(&db.owner).await?;
    sqlx::query("SELECT * FROM rss_transactional_messaging.reclaim_published_bodies((extract(epoch FROM clock_timestamp())*1000000)::bigint,0,1024,1048576)").execute(&db.owner).await?;
    let retired:bool=sqlx::query_scalar("SELECT payload IS NULL AND body_retired FROM rss_transactional_messaging.outbox WHERE message_id=$1").bind(id).fetch_one(&db.owner).await?;
    assert!(retired);
    Ok(())
}
