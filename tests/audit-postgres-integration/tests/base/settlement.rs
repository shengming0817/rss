use crate::{
    barrier,
    pg::{self, TENANT},
    support::*,
};
use rss_audit_postgres::{Error, Integrity, PgAudit};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn interrupted_commit_returns_unknown_and_original_bytes_recover_once() -> anyhow::Result<()>
{
    pg::prove(&[AUDIT], async |db| {
        let cancel = CancellationToken::new();
        let c = control(&cancel)?;
        let input = record(TENANT, "recover", b"original")?;
        let size = u32::try_from(input.canonical_bytes().len())?;
        let capacity = rss_audit_postgres::WriteBudget::new(1, size, size)?;
        let store = PgAudit::new(db.writer.clone(), Integrity::Plain, capacity, &c).await?;
        let staged = input.clone();
        confirm_aborted_callback(db, &store).await?;
        let mut blocker = barrier::hold_commit(&db.admin).await?;
        let attempt =
            store.write_tx_with_context(input.identity().tenant(), &c, (), move |_, tx| {
                Box::pin(async move {
                    tx.append(&staged).await?;
                    tx.with_connection(|c| {
                        Box::pin(async move {
                            sqlx::query("INSERT INTO public.business_changes VALUES ('recover')")
                                .execute(c)
                                .await
                        })
                    })
                    .await?;
                    Ok::<_, Error>(())
                })
            });
        let (outcome, interrupted) = tokio::join!(
            attempt,
            barrier::cancel_commit(&db.admin, &mut blocker, &cancel, || {
                assert!(matches!(
                    store.try_admit(std::slice::from_ref(&input)),
                    Err(Error::WriteBusy)
                ));
                Ok(())
            })
        );
        let retired = interrupted?;
        assert!(outcome.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |error| matches!(
                error,
                rss_audit_postgres::TransactionError::Audit(Error::Cancelled(
                    rss_transactional_messaging::transaction::LocalTxDeadlineStage::Commit
                ))
            ),
            |_| false
        ));
        blocker.rollback().await?;
        barrier::wait_retired(&db.admin, retired).await?;
        let durable = pg::count(&db.admin, "SELECT count(*) FROM rss_audit.records").await?;
        assert!(durable == 0 || durable == 1);
        assert_eq!(
            durable,
            pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?
        );
        let fresh = CancellationToken::new();
        let c = control(&fresh)?;
        let first = committed(store.append(&input, &c).await)?;
        let replay = committed(store.append(&input, &c).await)?;
        assert_eq!(first.inserted(), durable == 0);
        assert!(!replay.inserted());
        assert_eq!(replay.record().position(), first.record().position());
        assert_eq!(
            replay.record().prepared().canonical_bytes(),
            input.canonical_bytes()
        );
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_audit.records").await?,
            1
        );
        Ok(())
    })
    .await
}

async fn confirm_aborted_callback(db: &pg::Database, store: &PgAudit) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    let staged = record(TENANT, "aborted", b"staged")?;
    let attempt = store
        .write_tx_with_context(staged.identity().tenant(), &c, (), move |_, tx| {
            Box::pin(async move {
                tx.append(&staged).await?;
                let caught = tx
                    .with_connection(|conn| {
                        Box::pin(async move { sqlx::query("SELECT 1 / 0").execute(conn).await })
                    })
                    .await;
                assert!(caught.is_err());
                Ok::<_, Error>(())
            })
        })
        .await;
    assert!(attempt.fold(
        |_| false,
        |_| false,
        |error| matches!(error, rss_audit_postgres::TransactionError::Audit(_)),
        |_| false,
        |_| false,
        |_| false
    ));
    assert_eq!(
        pg::count(&db.admin, "SELECT count(*) FROM rss_audit.records").await?,
        0
    );
    Ok(())
}
