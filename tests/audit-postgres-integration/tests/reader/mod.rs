use super::*;
use rss_audit_postgres::PgAuditReader;

pub(super) async fn run(
    writer: &PgAudit,
    pool: &PgPool,
    admin: &PgPool,
    control: &Control<'_, TestClock>,
) -> anyhow::Result<()> {
    let prepared = writer
        .prepare(event(tenant()?, "reader", "source", vec![42])?, control)
        .await?;
    committed(writer.append(&prepared, control).await)?;
    let plain = PgAuditReader::new(pool.clone(), Integrity::Plain, control).await?;
    let page = committed(
        plain
            .read_page(
                Cursor::start(tenant()?),
                ReadLimit::new(1, 131072)?,
                control,
            )
            .await,
    )?;
    assert!(!page.records().is_empty());
    let reader = PgAuditReader::new(pool.clone(), Integrity::Ledger(auth()?), control).await?;
    read_and_reject_write(&reader, admin, control).await?;
    Ok(())
}

async fn read_and_reject_write(
    reader: &PgAuditReader,
    admin: &PgPool,
    control: &Control<'_, TestClock>,
) -> anyhow::Result<()> {
    let page = committed(
        reader
            .read_page(
                Cursor::start(tenant()?),
                ReadLimit::new(1, 131072)?,
                control,
            )
            .await,
    )?;
    assert!(!page.records().is_empty());
    let verified = committed(
        reader
            .read_verified(
                tenant()?,
                rss_ledger::Sequence::new(0),
                rss_ledger_postgres::ReadLimit::new(1, 1_048_576)?,
                control,
            )
            .await,
    )?;
    assert!(verified.ledger_verification().count() > 0);
    let empty = TenantId::parse("a0000000-0000-4000-8000-000000003395")?;
    let tenant_id = empty.to_string();
    let attempt = reader
        .read_tx_with_context(empty, control, (), move |_, tx| {
            Box::pin(async move {
                tx.with_connection(move |c| {
                    Box::pin(async move {
                        sqlx::query("SELECT * FROM rss_audit.append_batch($1::uuid,ARRAY['reader'],ARRAY['denied'],ARRAY[1::bigint],ARRAY['x'::bytea],ARRAY[NULL::bigint])")
                            .bind(tenant_id)
                            .execute(c)
                            .await?;
                        Ok::<_, sqlx::Error>(())
                    })
                })
                .await
            })
        })
        .await;
    rolled_back(attempt, |e| {
        matches!(e, TransactionError::Operation(sql)
        if sql.as_database_error().and_then(|e| e.code()).as_deref() == Some("25006"))
    });
    let untouched: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM rss_audit.records WHERE tenant_id=$1::uuid) AND NOT EXISTS(SELECT FROM rss_ledger.heads WHERE tenant_id=$1::uuid)")
        .bind(empty.to_string()).fetch_one(admin).await?;
    assert!(untouched);
    Ok(())
}
