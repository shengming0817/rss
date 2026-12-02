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
        prove_reader_permissions(&pool).await?;
        let mut tx = pg::begin(&pool, TENANT).await?;
        let other = request(OTHER, "same", OTHER.as_bytes())?;
        let wrong_scope = rss_ledger_postgres::read_window_in_transaction(
            &mut tx,
            &auth()?,
            other.ledger(),
            Sequence::new(0),
            ReadLimit::new(1, 4096)?,
            &c,
        )
        .await;
        assert!(matches!(
            wrong_scope,
            Err(Error::Protocol(rss_ledger::Error::ScopeMismatch))
        ));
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
        sqlx::query("ALTER TABLE rss_ledger.entries NO FORCE ROW LEVEL SECURITY")
            .execute(&db.admin)
            .await?;
        assert!(matches!(
            PgLedger::new(pool.clone(), auth()?, &c).await,
            Err(Error::Admission(
                rss_ledger_postgres::AdmissionViolation::Rls
            ))
        ));
        pool.close().await;
        Ok(())
    })
    .await
}

async fn prove_reader_permissions(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    assert_eq!(
        pg::count(pool, "SELECT count(*) FROM rss_ledger.entries").await?,
        0
    );
    assert_eq!(
        pg::count(pool, "SELECT count(*) FROM rss_ledger.heads").await?,
        0
    );
    let writable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_tables WHERE schemaname = 'rss_ledger' AND
            has_table_privilege(format('%I.%I', schemaname, tablename), 'INSERT,UPDATE,DELETE,TRUNCATE'))"
    ).fetch_one(pool).await?;
    assert!(!writable, "reader may mutate component tables");
    let executable: Vec<String> = sqlx::query_scalar(
        "SELECT proname::text FROM pg_proc WHERE pronamespace='rss_ledger'::regnamespace
         AND has_function_privilege(oid, 'EXECUTE')",
    )
    .fetch_all(pool)
    .await?;
    assert!(
        executable.is_empty(),
        "unexpected ledger reader grants {executable:?}"
    );
    Ok(())
}
