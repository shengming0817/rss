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
    let writer = PgAudit::new(db.writer.clone(), Integrity::Plain, budget()?, &c).await?;
    for tenant in [TENANT, OTHER] {
        committed(
            writer
                .append(&record(tenant, "same", tenant.as_bytes())?, &c)
                .await,
        )?;
    }
    let reader_pool = db.reader().await?;
    let reader = PgAuditReader::new(reader_pool.clone(), Integrity::Plain, &c).await?;
    let tenant = TenantId::parse(TENANT)?;
    let page = committed(
        reader
            .read_page(Cursor::start(tenant), ReadLimit::new(2, 4096)?, &c)
            .await,
    )?;
    assert_eq!(page.records().len(), 1);
    assert_eq!(page.records()[0].prepared().identity().tenant(), tenant);
    let mut tx = pg::begin(&reader_pool, TENANT).await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT tenant_id::text FROM rss_audit.records")
            .fetch_all(&mut *tx)
            .await?,
        [TENANT]
    );
    tx.rollback().await?;
    let denied = PgAudit::new(reader_pool.clone(), Integrity::Plain, budget()?, &c).await?;
    assert!(matches!(
        committed(denied.append(&record(TENANT, "forbidden", b"x")?, &c).await),
        Err(Error::Storage {
            kind: StorageFailure::PermissionDenied,
            ..
        })
    ));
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
    reader_pool.close().await;
    Ok(())
}
