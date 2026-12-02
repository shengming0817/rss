use super::{
    fixture::{self, Fixture},
    support::*,
};
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::message::MessageId;
use rss_transactional_messaging_recovery::*;
fn target(f: &Fixture) -> Result<Target> {
    Ok(Target::DeadLetter(DeadLetterId::parse(
        &f.typed("recovery_operator")?.dead_letter,
    )?))
}
async fn replay(f: &Fixture, op: OperationId, id: &str) -> Result<AuthorizedMutation> {
    request(target(f)?, op, 1, Action::Replay(MessageId::parse(id)?)).await
}
async fn facts(f: &Fixture, r: &AuthorizedMutation) -> Result<(i64, i64, i64)> {
    let Action::Replay(id) = r.request().action() else {
        anyhow::bail!("expected replay")
    };
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM rss_transactional_messaging.recovery_operations WHERE
                 tenant_id=$1::uuid AND operation_id=$2::uuid), (SELECT count(*) FROM
                 rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$3), (SELECT
                 recovery_version FROM rss_transactional_messaging.consumer_dead_letter WHERE
                 tenant_id=$1::uuid AND id=$4::uuid)")
        .bind(r.request().tenant().to_string()).bind(r.request().operation().to_string()).bind(id.as_str()).bind(r.request().target().key()).fetch_one(&f.admin).await?)
}
#[tokio::test]
async fn concurrent_replay_has_one_exact_durable_receipt() -> Result<()> {
    fixture::run(async |f| {
        let op = OperationId::new();
        let r = replay(f, op, "new-id").await?;
        let store = operator(f).await?;
        let bound = binding(1)?;
        let (a, b) = tokio::join!(
            store.mutate(bound, &r, deadline()?),
            store.mutate(bound, &r, deadline()?)
        );
        store.close().await;
        let reopened = operator(f).await?;
        let durable = reopened
            .receipt(bound, &r, deadline()?)
            .await?
            .context("missing durable receipt")?;
        for receipt in [a.into_result()?, b.into_result()?, durable] {
            assert_eq!(
                (
                    receipt.request.digest(),
                    receipt.outcome,
                    receipt.version.get()
                ),
                (r.request().digest(), Outcome::Replayed, 2)
            );
        }
        let conflict = replay(f, op, "different-id").await?;
        assert_eq!(
            reopened
                .mutate(bound, &conflict, deadline()?)
                .await
                .into_result()
                .err()
                .context("operation unexpectedly committed")?
                .error(),
            &Error::Conflict
        );
        assert_eq!(facts(f, &r).await?, (1, 1, 2));
        assert_eq!(facts(f, &conflict).await?, (1, 0, 2));
        reopened.close().await;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn refused_receipt_rolls_back_every_replay_write() -> Result<()> {
    fixture::run(async |f|{
        let r=replay(f,OperationId::new(),"rollback").await?;
        let store=operator(f).await?;
        sqlx::raw_sql("ALTER TABLE rss_transactional_messaging.recovery_operations ADD CONSTRAINT
                 refuse_test_receipt CHECK (replay_message_id <> 'rollback')")
            .execute(&f.admin).await?;
        let failure=store.mutate(binding(1)?,&r,deadline()?).await;
        assert!(failure.fold(|_|false,|_|false,|_|true,|_|false,|_|false,|_|false));
        assert_eq!(facts(f,&r).await?,(0,0,1));
        sqlx::raw_sql("ALTER TABLE rss_transactional_messaging.recovery_operations DROP CONSTRAINT refuse_test_receipt")
            .execute(&f.admin).await?;
        store.mutate(binding(1)?,&r,deadline()?).await.into_result()?;
        assert_eq!(facts(f,&r).await?,(1,1,2));
        store.close().await;
        Ok(())
    }).await
}
#[tokio::test]
async fn interrupted_commit_preserves_unknown_and_allows_exact_readback() -> Result<()> {
    fixture::run(async |f|{
        let r=replay(f,OperationId::new(),"unknown").await?;
        let store=operator(f).await?;
        sqlx::raw_sql("CREATE FUNCTION public.delay_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 PERFORM pg_advisory_xact_lock(3462); RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER
                 delay_receipt AFTER INSERT ON rss_transactional_messaging.recovery_operations DEFERRABLE
                 INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.delay_receipt()")
            .execute(&f.admin).await?;
        let mut blocker=f.admin.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(3462)")
            .execute(&mut *blocker).await?;
        let pid=crate::barrier::pid(&mut blocker).await?;
        let interrupt=async{
            let writer=crate::barrier::waiting(&f.admin,pid,Some("COMMIT")).await?;
            let killed:bool=sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(writer).fetch_one(&f.admin).await?;
            anyhow::ensure!(killed,"COMMIT backend already gone");
            crate::barrier::wait_retired(&f.admin,writer).await
        };
        let bound=binding(1)?;
        let (result,stopped)=tokio::join!(store.mutate(bound,&r,deadline()?),interrupt);
        stopped?;
        assert!(result.fold(|_|false,|_|false,|_|false,|_|false,|_|true,|_|false));
        blocker.rollback().await?;
        store.close().await;
        let reopened=operator(f).await?;
        assert!(reopened.receipt(bound,&r,deadline()?).await?.is_none());
        assert_eq!(facts(f,&r).await?,(0,0,1));
        reopened.mutate(bound,&r,deadline()?).await.into_result()?;
        assert_eq!(facts(f,&r).await?,(1,1,2));
        reopened.close().await;
        Ok(())
    }).await
}
