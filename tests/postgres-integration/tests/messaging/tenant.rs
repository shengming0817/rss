use crate::db::*;
use anyhow::{Context, Result};
use rss_request_context::TenantId;
use rss_transactional_messaging::fence::ExecutionBinding;

#[tokio::test]
async fn same_id_is_independent_under_restricted_logins() -> Result<()> {
    run(Encoding::Utf8, scenario).await
}

async fn scenario(db: &Db) -> Result<()> {
    let first = binding(1)?;
    let second = ExecutionBinding::new(first.storage(), TenantId::parse(OTHER)?, first.epoch());
    for bound in [first, second] {
        seed(db, "shared", None, bound).await?;
    }
    seed_inbox(db, [first, second]).await?;
    visible_rows(db, [first, second]).await?;
    role_permissions(db).await
}

async fn seed_inbox(db: &Db, tenants: [ExecutionBinding; 2]) -> Result<()> {
    for bound in tenants {
        let mut tx = db.worker.begin().await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(bound.tenant().to_string())
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO rss_transactional_messaging.inbox(tenant_id,message_id,consumer_group,contract,lease_token,lease_until)
            VALUES($1::uuid,'shared','local','orders.created',gen_random_uuid(),clock_timestamp())")
            .bind(bound.tenant().to_string()).execute(&mut *tx).await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn visible_rows(db: &Db, tenants: [ExecutionBinding; 2]) -> Result<()> {
    const OUTBOX: &str =
        "SELECT tenant_id::text FROM rss_transactional_messaging.outbox WHERE message_id='shared'";
    const INBOX: &str =
        "SELECT tenant_id::text FROM rss_transactional_messaging.inbox WHERE message_id='shared'";
    for (pool, query) in [
        (&db.writer, OUTBOX),
        (&db.worker, OUTBOX),
        (&db.worker, INBOX),
    ] {
        for bound in tenants {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
                .bind(bound.tenant().to_string())
                .execute(&mut *tx)
                .await?;
            let visible: Vec<String> = sqlx::query_scalar(query).fetch_all(&mut *tx).await?;
            assert_eq!(visible, [bound.tenant().to_string()]);
            tx.rollback().await?;
        }
    }
    Ok(())
}

async fn role_permissions(db: &Db) -> Result<()> {
    let claim =
        "SELECT seq FROM rss_transactional_messaging.claim_outbox($1::uuid,'orders',1,1,10000)";
    let mismatch = sqlx::query(claim)
        .bind(OTHER)
        .fetch_all(&db.worker)
        .await
        .err()
        .context("mismatched tenant accepted")?;
    assert_eq!(
        mismatch
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("22023")
    );
    let pending:i64 = sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox WHERE status='pending' AND message_id='shared'").fetch_one(&db.owner).await?;
    assert_eq!(pending, 2);
    assert_eq!(
        sqlx::query(claim)
            .bind(TENANT)
            .fetch_all(&db.worker)
            .await?
            .len(),
        1
    );
    let producer_access:bool = sqlx::query_scalar("SELECT has_function_privilege(current_user,'rss_transactional_messaging.append_outbox(bytea,jsonb)','EXECUTE')").fetch_one(&db.worker).await?;
    assert!(!producer_access);
    let error = sqlx::query(claim)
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
