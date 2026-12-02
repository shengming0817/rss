use crate::{
    barrier,
    pg::{self, TENANT},
    support::*,
};
use rss_ledger_postgres::PgLedger;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn interrupted_commit_returns_unknown_and_original_identity_recovers_once()
-> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        let cancel = CancellationToken::new();
        let c = control(&cancel)?;
        let store = PgLedger::new(db.writer.clone(), auth()?, &c).await?;
        let item = request(TENANT, "recover", b"exact")?;
        let staged = item.clone();
        confirm_aborted_callback(db, &store).await?;
        let mut blocker = barrier::hold_commit(&db.admin).await?;
        let attempt = store.local_tx(item.ledger().tenant(), &c, move |tx| {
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
                Ok(())
            })
        });
        let (result, interrupted) = tokio::join!(
            attempt,
            barrier::cancel_commit(&db.admin, &mut blocker, &cancel, || Ok(()))
        );
        let retired = interrupted?;
        assert!(result.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |error| matches!(
                error,
                rss_ledger_postgres::Error::Cancelled(
                    rss_transactional_messaging::transaction::LocalTxDeadlineStage::Commit
                )
            ),
            |_| false
        ));
        blocker.rollback().await?;
        barrier::wait_retired(&db.admin, retired).await?;
        let durable = pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?;
        assert!(durable == 0 || durable == 1);
        assert_eq!(
            durable,
            pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?
        );
        assert_eq!(
            durable,
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.heads").await?
        );
        let fresh = CancellationToken::new();
        let c = control(&fresh)?;
        let first = committed(store.append(&item, &c).await)?;
        let replay = committed(store.append(&item, &c).await)?;
        assert_eq!(first.inserted(), durable == 0);
        assert!(!replay.inserted());
        assert_eq!(first.entry(), replay.entry());
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
            1
        );
        Ok(())
    })
    .await
}

async fn confirm_aborted_callback(db: &pg::Database, store: &PgLedger) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    let staged = request(TENANT, "aborted", b"staged")?;
    let attempt = store
        .local_tx(staged.ledger().tenant(), &c, move |tx| {
            Box::pin(async move {
                tx.append(&staged).await?;
                let caught = tx
                    .with_connection(|conn| {
                        Box::pin(async move { sqlx::query("SELECT 1 / 0").execute(conn).await })
                    })
                    .await;
                assert!(caught.is_err());
                Ok::<_, rss_ledger_postgres::Error>(())
            })
        })
        .await;
    assert!(attempt.fold(
        |_| false,
        |_| false,
        |error| matches!(error, rss_ledger_postgres::Error::Storage(_)),
        |_| false,
        |_| false,
        |_| false
    ));
    assert_eq!(
        pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
        0
    );
    Ok(())
}
