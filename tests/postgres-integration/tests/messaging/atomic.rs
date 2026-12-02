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
    run(
        Encoding::Utf8,
        staged_terminal_writes_rollback_together_and_rejection_uses_savepoint_on,
    )
    .await
}

async fn staged_terminal_writes_rollback_together_and_rejection_uses_savepoint_on(
    db: &Db,
) -> Result<()> {
    let bound = binding(1)?;
    effect::table(db).await?;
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
        gate.entered.notified().await;
        assert_eq!(state(db, "callback").await?, (0, None, "publishing".into()));
        gate.resume.notify_one();
        Ok::<_, anyhow::Error>(())
    };
    let ((_, attempt), ()) = tokio::try_join!(one(&p, bound), observe)?;
    let (outcome, _, cleanup) = attempt.into_parts();
    assert_eq!(outcome.status(), Status::InfrastructureTransient);
    assert!(cleanup.is_none());
    assert_eq!(state(db, "callback").await?, (0, None, "pending".into()));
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
#[tokio::test]
async fn in_flight_effect_requires_both_live_leases() -> Result<()> {
    run(
        Encoding::Utf8,
        in_flight_effect_requires_both_live_leases_on,
    )
    .await
}

async fn in_flight_effect_requires_both_live_leases_on(db: &Db) -> Result<()> {
    let bound = binding(1)?;
    effect::table(db).await?;
    for (id, expire) in [("renew", false), ("lost", true)] {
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
            gate.entered.notified().await;
            if expire {
                sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_id=$1").bind(id).execute(&db.owner).await?;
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
        let ((_, attempt), ()) = tokio::try_join!(one(&p, bound), observe)?;
        let status = attempt.into_parts().0.status();
        if expire {
            assert_ne!(status, Status::Committed);
            assert_eq!(state(db, id).await?, (0, None, "publishing".into()));
        } else {
            assert_eq!(status, Status::Committed);
            assert_eq!(
                state(db, id).await?,
                (1, Some("succeeded".into()), "published".into())
            );
        }
    }
    Ok(())
}
