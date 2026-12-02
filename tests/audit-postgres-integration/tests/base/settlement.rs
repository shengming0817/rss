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
        let store = PgAudit::new(db.writer.clone(), Integrity::Plain, budget()?, &c).await?;
        let input = record(TENANT, "recover", b"original")?;
        let staged = input.clone();
        let blocker = barrier::hold_commit(&db.admin).await?;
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
        let (outcome, interrupted) =
            tokio::join!(attempt, barrier::interrupt_commit(&db.admin, blocker));
        interrupted?;
        assert!(outcome.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true,
            |_| false
        ));
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_audit.records").await?,
            0
        );
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?,
            0
        );
        let first = committed(store.append(&input, &c).await)?;
        let replay = committed(store.append(&input, &c).await)?;
        assert!(first.inserted() && !replay.inserted());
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
