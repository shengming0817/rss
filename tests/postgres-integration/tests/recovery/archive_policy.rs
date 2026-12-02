use crate::fixture;
use anyhow::{Context, Result};
use rss_transactional_messaging_recovery::OperationId;
#[tokio::test]
async fn recorded_version_must_still_cover_policy_at_purge() -> Result<()> {
    crate::fixture::run(scenario).await
}
async fn scenario(f: &crate::fixture::Fixture) -> anyhow::Result<()> {
    let role = f.typed("archive_worker")?;
    let worker = role.pg.pool().await?;
    let mut conn = worker.acquire().await?;
    sqlx::query(
        "SELECT set_config('rss.tenant_id',$1,false),
                 set_config('rss.storage_target',repeat('01',16),false),
                 set_config('rss.storage_lineage',repeat('02',16),false),
                 set_config('rss.execution_epoch','1',false)",
    )
    .bind(fixture::TENANT)
    .execute(&mut *conn)
    .await?;
    let op = OperationId::new().to_string();
    let digest = [9u8; 32];
    let claim:serde_json::Value=sqlx::query_scalar("SELECT
                 rss_transactional_messaging.archive_claim($1::uuid,$2::uuid,1,$3,172800,604800,false,60000,4)")
    .bind(&op).bind(&role.dead_letter).bind(digest.as_slice()).fetch_one(&mut *conn).await?;
    let token = claim["job"]["lease_token"]
        .as_str()
        .context("claim token")?;
    let generation = claim["job"]["generation"]
        .as_str()
        .context("claim generation")?;
    let horizon = claim["now"].as_i64().context("database time")?
        + claim["receipt"]
            .as_i64()
            .context("receipt floor")?
            .max(604800)
        + 600;
    let bytes = b"PG repository evidence";
    let mut object = serde_json::json!({"key":format!("consumer/{}/{}/{generation}.v1.enc",fixture::TENANT,role.dead_letter),
    "length":bytes.len(),"checksum":ring::digest::digest(&ring::digest::SHA256,bytes).as_ref(),"retainUntil":horizon,"version":null});
    sqlx::query("SELECT rss_transactional_messaging.archive_prepare($1::uuid,$2::uuid,$3,$4,$5)")
        .bind(&op)
        .bind(token)
        .bind(digest.as_slice())
        .bind(&object)
        .bind(bytes.as_slice())
        .execute(&mut *conn)
        .await?;
    object["version"] = serde_json::json!("recorded-version");
    sqlx::query(
        "SELECT rss_transactional_messaging.archive_record($1::uuid,$2::uuid,$3,$4::uuid,$5)",
    )
    .bind(&op)
    .bind(token)
    .bind(digest.as_slice())
    .bind(generation)
    .bind(&object)
    .execute(&mut *conn)
    .await?;
    let purge = || {
        sqlx::query("SELECT rss_transactional_messaging.archive_purge($1::uuid,$2::uuid,$3,$4)")
            .bind(&op)
            .bind(token)
            .bind(digest.as_slice())
            .bind(&object)
    };
    use sqlx::Acquire;
    let mut control = conn.begin().await?;
    purge().execute(&mut *control).await?;
    control.rollback().await?;
    let snapshot = || {
        sqlx::query_as::<_,(Vec<u8>,bool,bool)>("SELECT d.capsule,j.purged,o.verified FROM rss_transactional_messaging.archive_jobs j JOIN
                 rss_transactional_messaging.consumer_dead_letter d ON
                 (d.tenant_id,d.id)=(j.tenant_id,j.dead_letter_id) JOIN
                 rss_transactional_messaging.archive_objects o USING(generation) WHERE
                 j.operation_id=$1::uuid AND o.tenant_id=j.tenant_id")
            .bind(&op)
    };
    let before = snapshot().fetch_one(&f.admin).await?;
    assert!(!before.0.is_empty() && !before.1 && before.2);
    sqlx::raw_sql(
        "UPDATE rss_transactional_messaging.policy SET
                 receipt_retention_seconds=receipt_retention_seconds+31536000",
    )
    .execute(&f.admin)
    .await?;
    let error = purge()
        .execute(&mut *conn)
        .await
        .err()
        .context("policy increase allowed HOT purge")?;
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("22023")
    );
    assert_eq!(snapshot().fetch_one(&f.admin).await?, before);
    drop(conn);
    worker.close().await;
    Ok(())
}
