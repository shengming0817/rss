use crate::db::*;
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::{
    message::{MessageFingerprint, MessagingDomain},
    outbox::OutboxRelayStore,
};
use rss_transactional_messaging_postgres::PgOutboxStore;
use std::num::NonZeroUsize;

#[tokio::test]
async fn sql_authored_bytes_survive_rust_claim_and_same_id_replay() -> Result<()> {
    run(Encoding::Utf8, scenario).await
}
async fn scenario(db: &Db) -> Result<()> {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../crates/transactional-messaging/message-wire-v1-vector.json"
    ))?;
    // Independent SQL client encodes the published frames without calling the Rust writer.
    let bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT string_agg(set_byte(decode('00','hex'),0,(frame->>'tag')::int) ||
        int8send(octet_length(value)::bigint) || value, ''::bytea ORDER BY ordinal)
        FROM jsonb_array_elements($1) WITH ORDINALITY AS f(frame,ordinal)
        CROSS JOIN LATERAL (SELECT decode(frame->>'hex','hex') AS value) v",
    )
    .bind(&vector["frames"])
    .fetch_one(&db.writer)
    .await?;
    append_and_replay(db, &bytes).await?;
    verify_claim(db, &bytes, &vector).await
}

async fn append_and_replay(db: &Db, bytes: &[u8]) -> Result<()> {
    let mut tx = db.writer.begin().await?;
    prepare(&mut tx, "sql-wire", "ключ").await?;
    assert_eq!(append(&mut tx, bytes, None).await?, "inserted");
    tx.commit().await?;
    let mut tx = db.writer.begin().await?;
    prepare(&mut tx, "sql-wire", "ключ").await?;
    assert_eq!(
        append(&mut tx, bytes, Some("transport-only")).await?,
        "already_present"
    );
    let mut drift = bytes.to_vec();
    *drift.last_mut().context("missing payload")? ^= 1;
    assert_eq!(append(&mut tx, &drift, None).await?, "conflict");
    tx.rollback().await?;
    reject_malformed_replay(db, bytes).await
}

async fn reject_malformed_replay(db: &Db, bytes: &[u8]) -> Result<()> {
    let mut malformed = bytes.to_vec();
    malformed.push(0);
    let mut tx = db.writer.begin().await?;
    prepare(&mut tx, "sql-wire", "ключ").await?;
    let err = append(&mut tx, &malformed, None)
        .await
        .err()
        .context("accepted trailing data")?;
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("22023")
    );
    tx.rollback().await?;
    Ok(())
}

async fn verify_claim(db: &Db, bytes: &[u8], vector: &serde_json::Value) -> Result<()> {
    let stored:String=sqlx::query_scalar("SELECT encode(fingerprint,'hex') FROM rss_transactional_messaging.outbox WHERE message_id='wire-complete'").fetch_one(&db.writer).await?;
    assert_eq!(Some(stored.as_str()), vector["sha256"].as_str());
    let bound = binding(1)?;
    let runtime = db.runtime(bound).await?;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        MessagingDomain::parse("sql-wire")?,
        budget()?,
    )?;
    let claimed = store
        .claim_partition_heads(bound, NonZeroUsize::MIN, deadline()?)
        .await
        .into_result()?
        .into_iter()
        .next()
        .context("SQL message not claimable")?;
    let envelope = PgOutboxStore::<()>::message(&claimed).envelope();
    assert_eq!(envelope.canonical_bytes(), bytes);
    assert_eq!(
        MessageFingerprint::of(envelope)
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        stored
    );
    runtime.close().await;
    Ok(())
}
