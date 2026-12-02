use crate::{
    pg::{self, OTHER, TENANT},
    support::*,
};
use rss_audit_postgres::{
    Cursor, Error, Integrity, PgAudit, PgAuditReader, ReadLimit, StorageFailure,
};
use rss_request_context::TenantId;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn role_grants_tenant_policy_and_reader_transaction_are_enforced_by_postgres()
-> anyhow::Result<()> {
    pg::prove(&[AUDIT], run).await
}

async fn run(db: &pg::Database) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    seed_tenants(db, &c).await?;
    let tenant = TenantId::parse(TENANT)?;
    reader_login_access(db, tenant, &c).await?;
    writer_login_cannot_mutate_from_reader(db, tenant).await?;
    sqlx::query("ALTER TABLE rss_audit.records NO FORCE ROW LEVEL SECURITY")
        .execute(&db.admin)
        .await?;
    assert!(matches!(
        PgAuditReader::new(db.writer.clone(), Integrity::Plain, &c).await,
        Err(Error::Admission(
            rss_audit_postgres::AdmissionViolation::Rls
        ))
    ));
    Ok(())
}

async fn seed_tenants(
    db: &pg::Database,
    c: &rss_audit_postgres::Control<'_, crate::pg_clock::TestClock>,
) -> anyhow::Result<()> {
    let writer = PgAudit::new(db.writer.clone(), Integrity::Plain, budget()?, c).await?;
    for tenant in [TENANT, OTHER] {
        committed(
            writer
                .append(&record(tenant, "same", tenant.as_bytes())?, c)
                .await,
        )?;
    }
    Ok(())
}

async fn reader_login_access(
    db: &pg::Database,
    tenant: TenantId,
    c: &rss_audit_postgres::Control<'_, crate::pg_clock::TestClock>,
) -> anyhow::Result<()> {
    let reader_pool = db.reader().await?;
    let reader = PgAuditReader::new(reader_pool.clone(), Integrity::Plain, c).await?;
    let page = committed(
        reader
            .read_page(Cursor::start(tenant), ReadLimit::new(2, 4096)?, c)
            .await,
    )?;
    assert_eq!(page.records().len(), 1);
    assert_eq!(page.records()[0].prepared().identity().tenant(), tenant);
    prove_released_scope(&reader_pool).await?;
    verify_scoped_rows(&reader_pool).await?;
    let denied = PgAudit::new(reader_pool.clone(), Integrity::Plain, budget()?, c).await?;
    assert!(matches!(
        committed(denied.append(&record(TENANT, "forbidden", b"x")?, c).await),
        Err(Error::Storage {
            kind: StorageFailure::PermissionDenied,
            ..
        })
    ));
    reader_pool.close().await;
    Ok(())
}

async fn writer_login_cannot_mutate_from_reader(
    db: &pg::Database,
    tenant: TenantId,
) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    let reader = PgAuditReader::new(db.writer.clone(), Integrity::Plain, &c).await?;
    let attempt = reader
        .read_tx_with_context(tenant, &c, (), |_, tx| {
            Box::pin(async move {
                tx.with_connection(|c| {
                    Box::pin(async move {
                        sqlx::query("INSERT INTO public.business_changes VALUES ('reader')")
                            .execute(c)
                            .await
                    })
                })
                .await?;
                Ok::<_, sqlx::Error>(())
            })
        })
        .await;
    assert!(attempt.fold(|_|false,|_|false,|error| matches!(error,
            rss_audit_postgres::TransactionError::Operation(sqlx::Error::Database(e)) if e.code().as_deref()==Some("25006")),|_|false,|_|false,|_|false));
    Ok(())
}

async fn prove_released_scope(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    assert_eq!(
        pg::count(pool, "SELECT count(*) FROM rss_audit.records").await?,
        0
    );
    let writable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_tables WHERE schemaname = 'rss_audit' AND
            has_table_privilege(format('%I.%I', schemaname, tablename), 'INSERT,UPDATE,DELETE,TRUNCATE'))"
    ).fetch_one(pool).await?;
    assert!(!writable, "reader may mutate component tables");
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT has_sequence_privilege('rss_audit.positions','USAGE,UPDATE')"
        )
        .fetch_one(pool)
        .await?
    );
    Ok(())
}

async fn verify_scoped_rows(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    let mut tx = pg::begin(pool, TENANT).await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT tenant_id::text FROM rss_audit.records")
            .fetch_all(&mut *tx)
            .await?,
        [TENANT]
    );
    tx.rollback().await?;
    Ok(())
}
