//! Each scenario owns a fresh PG server; only setup and observations use its administrator.
use anyhow::{Context, Result, ensure};
use futures::FutureExt as _;
use serde::{Deserialize, Serialize};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

pub const TENANT: &str = "11111111-2222-4333-8444-555555555555";
pub const OTHER: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const LOGIN: &str = "saga_runtime";
const PASSWORD: &str = "fixture-only";
const PREPARE: Duration = Duration::from_secs(180);
const CLEANUP: Duration = Duration::from_secs(15);

#[derive(Clone, Serialize, Deserialize)]
pub struct Login {
    host: String,
    port: u16,
    database: String,
    pg_ca: String,
}
impl Login {
    fn options(&self) -> PgConnectOptions {
        PgConnectOptions::new()
            .host(&self.host)
            .port(self.port)
            .database(&self.database)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(self.pg_ca.as_bytes().to_vec())
    }
    pub async fn pool(&self) -> Result<PgPool> {
        self.pool_with_connections(4).await
    }
    pub async fn pool_with_connections(&self, max: u32) -> Result<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(max)
            .connect_with(
                self.options()
                    .username(LOGIN)
                    .password(PASSWORD)
                    .application_name("saga-worker"),
            )
            .await?)
    }
    pub fn example_input(&self, tenant: &str) -> serde_json::Value {
        serde_json::json!({"host":self.host,"port":self.port,"database":self.database,
            "pg_ca":self.pg_ca,"username":LOGIN,"password":PASSWORD,"tenant":tenant})
    }
}
pub struct Database {
    pub admin: PgPool,
    pub login: Login,
}
impl Database {
    async fn install(pg: &testkit::DedicatedPg) -> Result<Self> {
        let p = pg.params();
        let login = Login {
            host: p.host.clone(),
            port: p.port,
            database: p.database.clone(),
            pg_ca: pg.ca_pem().into(),
        };
        let admin = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(login.options().username(&p.username).password(&p.password))
            .await?;
        let mut tx = admin.acquire().await?;
        sqlx::raw_sql(
            "CREATE ROLE saga_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
            CREATE ROLE saga_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS;
            GRANT CREATE ON DATABASE rss_test TO saga_owner; SET ROLE saga_owner;",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::raw_sql(rss_saga_postgres::MIGRATION_SQL)
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(
            "RESET ROLE; GRANT USAGE ON SCHEMA rss_saga TO saga_runtime;
            GRANT SELECT ON ALL TABLES IN SCHEMA rss_saga TO saga_runtime;
            GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_saga TO saga_runtime;",
        )
        .execute(&mut *tx)
        .await?;
        drop(tx);
        Ok(Self { admin, login })
    }
}
pub async fn prove(case: impl AsyncFnOnce(&Database) -> Result<()>) -> Result<()> {
    prove_with_budget(Duration::from_secs(80), case).await
}
pub async fn prove_with_budget(
    budget: Duration,
    case: impl AsyncFnOnce(&Database) -> Result<()>,
) -> Result<()> {
    #[allow(
        clippy::disallowed_methods,
        reason = "fixture preparation has an operational wall-clock budget"
    )]
    let end = Instant::now() + PREPARE;
    let pg = testkit::dedicated_postgres_tls("saga-t2", "saga-t2", end, CLEANUP)
        .await
        .context("PG preparation")?;
    let result = async {
        let db = timeout_at(end, Database::install(&pg))
            .await
            .context("schema preparation deadline")?
            .context("schema preparation")?;
        let behavior = timeout(
            budget,
            std::panic::AssertUnwindSafe(Box::pin(case(&db))).catch_unwind(),
        )
        .await
        .context("behavior deadline")
        .and_then(|r| {
            r.map_err(|panic| {
                let message = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("non-string panic");
                anyhow::anyhow!("behavior panicked: {message}")
            })
        })
        .and_then(|r| r.context("behavior"));
        let closed = timeout(CLEANUP, db.admin.close()).await;
        ensure!(
            closed.is_ok(),
            "pool cleanup timed out; behavior={behavior:?}"
        );
        behavior
    }
    .await;
    let removed = timeout(CLEANUP, pg.remove())
        .await
        .context("PG removal deadline")
        .and_then(|r| r);
    if let Err(e) = removed {
        anyhow::bail!("PG removal failed: {e:#}; scenario={result:?}");
    }
    result
}
