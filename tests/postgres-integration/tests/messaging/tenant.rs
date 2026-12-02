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
    role_permissions(db).await?;
    cross_tenant_writes(db).await?;
    storage_probe(db).await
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
    direct_permissions(db).await?;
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

async fn cross_tenant_writes(db: &Db) -> Result<()> {
    let mut writer = db.writer.begin().await?;
    let rejected = append(
        &mut writer,
        &message("cross-tenant", OTHER, None)?.canonical_bytes(),
        None,
    )
    .await
    .err()
    .context("session accepted another tenant's envelope")?;
    assert_eq!(
        rejected
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("22023")
    );
    writer.rollback().await?;
    let error = sqlx::query("INSERT INTO rss_transactional_messaging.inbox(tenant_id,message_id,consumer_group,contract,lease_token,lease_until)
        VALUES ($1::uuid,'cross-tenant','local','orders.created',gen_random_uuid(),clock_timestamp())")
        .bind(OTHER).execute(&db.worker).await.err().context("session inserted another tenant's receipt")?;
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    let count:i64=sqlx::query_scalar("SELECT (SELECT count(*) FROM rss_transactional_messaging.outbox WHERE message_id='cross-tenant')+
        (SELECT count(*) FROM rss_transactional_messaging.inbox WHERE message_id='cross-tenant')").fetch_one(&db.owner).await?;
    assert_eq!(count, 0);
    Ok(())
}
async fn storage_probe(db: &Db) -> Result<()> {
    use rss_transactional_messaging_postgres::{PgError, PgRuntime, PgStorageContractFailure};
    let bound = binding(1)?;
    db.runtime(bound).await?.close().await;
    sqlx::raw_sql(
        "ALTER TABLE rss_transactional_messaging.outbox_partitions NO FORCE ROW LEVEL SECURITY",
    )
    .execute(&db.owner)
    .await?;
    let incompatible = PgRuntime::connect(
        db.config.clone(),
        rss_examples::recovery::Timer,
        bound.storage(),
    )
    .await;
    assert!(matches!(
        incompatible,
        Err(PgError::IncompatibleStorageContract(
            PgStorageContractFailure::RlsPolicy
        ))
    ));
    Ok(())
}
async fn direct_permissions(db: &Db) -> Result<()> {
    for pool in [&db.writer, &db.worker] {
        for statement in [
            "INSERT INTO rss_transactional_messaging.outbox DEFAULT VALUES",
            "UPDATE rss_transactional_messaging.outbox SET partition_seq=0 WHERE false",
            "UPDATE rss_transactional_messaging.outbox_partitions SET declared=false WHERE false",
            "SELECT nextval('rss_transactional_messaging.outbox_seq_seq')",
        ] {
            denied(pool, statement).await?;
        }
    }
    for statement in [
        "SELECT rss_transactional_messaging.prepare_outbox_partitions('[]')",
        "SELECT rss_transactional_messaging.append_outbox(NULL,NULL)",
    ] {
        denied(&db.worker, statement).await?;
    }
    for statement in [
        "SELECT * FROM rss_transactional_messaging.next_outbox_wakeup(NULL,NULL)",
        "SELECT * FROM rss_transactional_messaging.outbox_lease(NULL,NULL,NULL,NULL,NULL,NULL)",
        "SELECT * FROM rss_transactional_messaging.settle_outbox(NULL,NULL,NULL,NULL,NULL,NULL,NULL)",
    ] {
        denied(&db.writer, statement).await?;
    }
    Ok(())
}

async fn denied(pool: &sqlx::PgPool, statement: &'static str) -> Result<()> {
    let error = sqlx::query(statement)
        .execute(pool)
        .await
        .err()
        .context("unexpected role grant")?;
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501"),
        "{statement}"
    );
    Ok(())
}
