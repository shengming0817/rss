use crate::message_fence as fence;
use crate::{
    pg::{Database, TENANT},
    pg_clock::TestClock,
};
use rss_request_context::{Deadline, TenantId};
use rss_transactional_messaging::{
    fence::{Epoch, ExecutionBinding},
    policy::OperationDeadline,
};
use rss_transactional_messaging_postgres::{
    MIGRATION_SQL, PgConfig, PgPassword, PgPrivateCa, PgRuntime, grant_consumer,
};
use std::{sync::Arc, time::Duration};

async fn install(db: &Database) -> anyhow::Result<()> {
    let mut conn = db.admin.acquire().await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS")
        .execute(&mut *conn)
        .await?;
    sqlx::raw_sql(MIGRATION_SQL).execute(&mut *conn).await?;
    let mut tx = db.admin.begin().await?;
    grant_consumer(&mut tx, "proof_writer").await?;
    tx.commit().await?;
    fence::provision(&db.admin).await?;
    Ok(())
}
pub fn execution() -> anyhow::Result<ExecutionBinding> {
    Ok(ExecutionBinding::new(
        fence::storage(),
        TenantId::parse(TENANT)?,
        Epoch::new(1)?,
    ))
}
pub fn deadline() -> anyhow::Result<OperationDeadline> {
    Ok(OperationDeadline::from_cutoff(
        Deadline::from_timeout(&TestClock, Duration::from_secs(10))?,
        &TestClock,
    ))
}
async fn connect(db: &Database) -> anyhow::Result<Arc<PgRuntime>> {
    let p = db.tls.params();
    Ok(Arc::new(
        PgRuntime::connect(
            PgConfig::new(
                &p.host,
                p.port,
                &p.database,
                "proof_writer",
                PgPassword::new("fixture-only"),
                PgPrivateCa::from_pem(db.tls.ca_pem().as_bytes().to_vec())?,
            ),
            TestClock,
            fence::storage(),
        )
        .await?,
    ))
}

pub async fn prove(
    schemas: &[(&'static str, &'static str)],
    scenario: impl AsyncFnOnce(&Database, &Arc<PgRuntime>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    crate::pg::prove_with(
        schemas,
        async |db| {
            install(db).await?;
            connect(db).await
        },
        scenario,
        async |runtime| runtime.close().await,
    )
    .await
}
