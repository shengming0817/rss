use crate::db::*;
use anyhow::{Context, Result};
use rss_request_context::TenantId;
use rss_transactional_messaging::fence::ExecutionBinding;

#[tokio::test]
async fn same_id_is_independent_under_restricted_logins() -> Result<()> {
    run(
        Encoding::Utf8,
        same_id_is_independent_under_restricted_logins_on,
    )
    .await
}

async fn same_id_is_independent_under_restricted_logins_on(db: &Db) -> Result<()> {
    let first = binding(1)?;
    let second = ExecutionBinding::new(first.storage(), TenantId::parse(OTHER)?, first.epoch());
    for bound in [first, second] {
        seed(db, "shared", None, bound).await?;
    }
    for pool in [&db.writer, &db.worker] {
        for bound in [first, second] {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
                .bind(bound.tenant().to_string())
                .execute(&mut *tx)
                .await?;
            let visible:Vec<String>=sqlx::query_scalar("SELECT tenant_id::text FROM rss_transactional_messaging.outbox WHERE message_id='shared'").fetch_all(&mut *tx).await?;
            assert_eq!(visible, [bound.tenant().to_string()]);
            tx.rollback().await?;
        }
    }
    let error = sqlx::query(
        "SELECT seq FROM rss_transactional_messaging.claim_outbox($1::uuid,'orders',1,1,10000)",
    )
    .bind(TENANT)
    .fetch_all(&db.writer)
    .await
    .err()
    .context("producer could claim")?;
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    Ok(())
}
