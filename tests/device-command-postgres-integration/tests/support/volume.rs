use super::*;
/// Populate background rows outside the observed transaction. The device store owns all measured operations.
pub async fn seed_rows(db: &Db<'_>, s: Scope, count: i32, terminal: bool) -> Result<()> {
    let rows=sqlx::query("INSERT INTO rss_device_command.commands
        (tenant_id,device_id,command_id,generation,authority_epoch,expected_digest,content_digest,queued_at,deadline,status,terminal_at,version)
        SELECT $1::uuid,$2::uuid,'background-' || $2::text || '-' || n,1,1,decode(repeat('07',32),'hex'),decode(repeat('04',32),'hex'),1,9223372036854775807,
        CASE WHEN $4 THEN 'cancelled' ELSE 'queued' END,CASE WHEN $4 THEN 2 ELSE NULL END,CASE WHEN $4 THEN 2 ELSE 1 END
        FROM generate_series(1,$3::integer) n")
        .bind(s.tenant().to_string()).bind(s.device().as_uuid().to_string()).bind(count).bind(terminal).execute(&db.owner).await?;
    anyhow::ensure!(
        i64::try_from(rows.rows_affected())? == i64::from(count),
        "incomplete fixture load"
    );
    Ok(())
}
