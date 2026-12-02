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
        let blocker = barrier::hold_commit(&db.admin).await?;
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
        let (result, interrupted) =
            tokio::join!(attempt, barrier::interrupt_commit(&db.admin, blocker));
        interrupted?;
        assert!(result.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true,
            |_| false
        ));
        for sql in [
            "SELECT count(*) FROM rss_ledger.heads",
            "SELECT count(*) FROM rss_ledger.entries",
            "SELECT count(*) FROM public.business_changes",
        ] {
            assert_eq!(pg::count(&db.admin, sql).await?, 0);
        }
        let first = committed(store.append(&item, &c).await)?;
        let replay = committed(store.append(&item, &c).await)?;
        assert!(first.inserted() && !replay.inserted());
        assert_eq!(first.entry(), replay.entry());
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
            1
        );
        Ok(())
    })
    .await
}
