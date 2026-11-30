use super::*;
mod budget;
mod structure;
pub(super) async fn run(
    pool: &PgPool,
    admin: &PgPool,
    control: &Control<'_, TestClock>,
) -> anyhow::Result<()> {
    structure::run(admin).await?;
    budget::run(pool).await?;
    borrowed_settings(pool, control).await?;
    runtime_drift(pool, admin, control).await
}

async fn runtime_drift(
    pool: &PgPool,
    admin: &PgPool,
    control: &Control<'_, TestClock>,
) -> anyhow::Result<()> {
    for (change, restore) in [
        (
            "ALTER TABLE rss_audit.records NO FORCE ROW LEVEL SECURITY",
            "ALTER TABLE rss_audit.records FORCE ROW LEVEL SECURITY",
        ),
        (
            "ALTER POLICY tenant_scope ON rss_audit.records USING (true)",
            "ALTER POLICY tenant_scope ON rss_audit.records USING (tenant_id = NULLIF(current_setting('rss.tenant_id', true), '')::uuid)",
        ),
        (
            "ALTER FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) SET search_path=public",
            "ALTER FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) SET search_path=pg_catalog,pg_temp",
        ),
        (
            "ALTER TABLE rss_audit.records ADD COLUMN extra integer DEFAULT 1",
            "ALTER TABLE rss_audit.records DROP COLUMN extra",
        ),
    ] {
        sqlx::raw_sql(change).execute(admin).await?;
        assert!(
            PgAudit::new(pool.clone(), Integrity::Plain, write_budget()?, control)
                .await
                .is_err(),
            "accepted drift: {change}"
        );
        sqlx::raw_sql(restore).execute(admin).await?;
        // Dropped columns remain physical drift: the fresh schema contract intentionally rejects them.
        if !change.contains("ADD COLUMN") {
            PgAudit::new(pool.clone(), Integrity::Plain, write_budget()?, control).await?;
        }
    }
    Ok(())
}

async fn borrowed_settings(pool: &PgPool, control: &Control<'_, TestClock>) -> anyhow::Result<()> {
    let plain = PgAudit::new(pool.clone(), Integrity::Plain, write_budget()?, control).await?;
    let ledger = PgAudit::new(
        pool.clone(),
        Integrity::Ledger(auth()?),
        write_budget()?,
        control,
    )
    .await?;
    let mut actual = pool.begin().await?;
    sqlx::raw_sql(
        "SET LOCAL search_path=public,pg_temp,pg_catalog; SET LOCAL quote_all_identifiers=on",
    )
    .execute(&mut *actual)
    .await?;
    plain.validate_connection(&mut actual, control).await?;
    ledger.validate_connection(&mut actual, control).await?;
    let quoted: String = sqlx::query_scalar("SHOW quote_all_identifiers")
        .fetch_one(&mut *actual)
        .await?;
    assert_eq!(quoted, "on");
    actual.rollback().await?;
    Ok(())
}
