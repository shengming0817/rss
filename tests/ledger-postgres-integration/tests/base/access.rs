use crate::{
    pg::{self, OTHER, TENANT},
    support::*,
};
use rss_ledger::Sequence;
use rss_ledger_postgres::{Error, PgLedger, ReadLimit};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn tenant_policy_and_function_privileges_apply_to_the_runtime_login() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        let cancel = CancellationToken::new();
        let c = control(&cancel)?;
        let store = PgLedger::new(db.writer.clone(), auth()?, &c).await?;
        for tenant in [TENANT, OTHER] {
            committed(
                store
                    .append(&request(tenant, "same", tenant.as_bytes())?, &c)
                    .await,
            )?;
        }
        let pool = db.reader().await?;
        let reader = PgLedger::new(pool.clone(), auth()?, &c).await?;
        let item = request(TENANT, "same", TENANT.as_bytes())?;
        let page = committed(
            reader
                .read_window(
                    item.ledger(),
                    Sequence::new(0),
                    ReadLimit::new(2, 4096)?,
                    &c,
                )
                .await,
        )?;
        assert_eq!(page.verified().entries().len(), 1);
        assert_eq!(page.verified().entries()[0].payload(), TENANT.as_bytes());
        let mut tx = pg::begin(&pool, TENANT).await?;
        for sql in [
            "SELECT tenant_id::text FROM rss_ledger.entries",
            "SELECT tenant_id::text FROM rss_ledger.heads",
        ] {
            assert_eq!(
                sqlx::query_scalar::<_, String>(sql)
                    .fetch_all(&mut *tx)
                    .await?,
                [TENANT]
            );
        }
        tx.rollback().await?;
        assert!(matches!(
            committed(reader.append(&request(TENANT, "denied", b"x")?, &c).await),
            Err(Error::PermissionDenied)
        ));
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
            2
        );
        pool.close().await;
        Ok(())
    })
    .await
}
