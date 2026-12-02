use crate::db::*;
use anyhow::{Context, Result};
use sqlx::PgConnection;

fn sqlstate(error: &sqlx::Error) -> Option<std::borrow::Cow<'_, str>> {
    error.as_database_error().and_then(|e| e.code())
}

#[tokio::test]
async fn installation_preserves_utf8_identity_limits_on_latin1() -> Result<()> {
    run(Encoding::Latin1, scenario).await
}

async fn scenario(db: &Db) -> Result<()> {
    let settings: (String, String) = sqlx::query_as(
        "SELECT current_setting('server_encoding'),current_setting('standard_conforming_strings')",
    )
    .fetch_one(&db.writer)
    .await?;
    assert_eq!(settings, ("LATIN1".into(), "off".into()));
    let valid = format!("{}a", "é".repeat(127));
    let long = "é".repeat(128);
    seed(db, "boundary", Some(&valid), binding(1)?).await?;
    for invalid in [&*long, "bad\u{7f}key"] {
        let mut tx = db.writer.begin().await?;
        let err = sqlx::query("SELECT rss_transactional_messaging.prepare_outbox_partitions($1)")
            .bind(serde_json::json!([["orders", invalid]]))
            .execute(&mut *tx)
            .await
            .err()
            .context("invalid partition prepared")?;
        assert_eq!(sqlstate(&err).as_deref(), Some("22023"));
        tx.rollback().await?;
    }
    // Expand just tag 13 of an otherwise valid wire message, bypassing Rust's length check.
    let mut bytes = message("boundary", TENANT, Some(&valid))?.canonical_bytes();
    let offset = bytes
        .windows(valid.len())
        .position(|w| w == valid.as_bytes())
        .context("missing partition frame")?;
    bytes[offset - 8..offset].copy_from_slice(&256u64.to_be_bytes());
    bytes.splice(offset..offset + valid.len(), long.bytes());
    let mut tx = db.writer.begin().await?;
    let err = append(&mut tx, &bytes, None)
        .await
        .err()
        .context("SQL decoder accepted an oversized key")?;
    assert_eq!(sqlstate(&err).as_deref(), Some("22023"));
    tx.rollback().await?;
    settlement_group_limits(db, &valid, &long).await
}

async fn settlement_group_limits(db: &Db, valid: &str, long: &str) -> Result<()> {
    let mut conn = db.worker.acquire().await?;
    let (seq,token,until):(i64,String,i64)=sqlx::query_as("SELECT seq,lease_token::text,(extract(epoch FROM lease_until)*1000000)::bigint FROM rss_transactional_messaging.claim_outbox($1::uuid,'orders',1,1,60000)")
            .bind(TENANT).fetch_one(&mut *conn).await?;
    // A valid group reaches the receipt check; invalid groups fail at the UTF-8 boundary.
    for (group, expected) in [(valid, "PZ005"), (long, "22023")] {
        let err = local_settlement(&mut conn, seq, &token, until, group)
            .await
            .err()
            .context("settled without a receipt")?;
        assert_eq!(sqlstate(&err).as_deref(), Some(expected));
    }
    Ok(())
}
async fn local_settlement(
    c: &mut PgConnection,
    seq: i64,
    token: &str,
    until: i64,
    group: &str,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT rss_transactional_messaging.settle_outbox($1::uuid,$2,$3::uuid,$4,'local_succeeded',NULL,$5)")
        .bind(TENANT).bind(seq).bind(token).bind(until).bind(group).fetch_one(c).await
}
