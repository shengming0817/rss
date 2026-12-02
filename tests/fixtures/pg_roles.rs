//! Per-test TLS PostgreSQL. The installer and observation connection are separate from callers.
use anyhow::Context;
use sqlx::{
    PgPool, Postgres, Transaction,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::time::Duration;

pub const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
pub const OTHER: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d480";

pub struct Database {
    pub admin: PgPool,
    pub writer: PgPool,
    pub tls: testkit::PgTlsFixture,
    pub network: testkit::BridgeNetwork,
}

impl Database {
    async fn install(schemas: &[(&'static str, &'static str)]) -> anyhow::Result<Self> {
        let network = testkit::bridge_network("proof-pg").await?;
        let tls = testkit::postgres_tls(
            testkit::NetworkAttachment {
                network: network.name(),
                dns_name: "proof-pg",
            },
            testkit::PgTlsServerIdentity::MatchingHost,
        )
        .await?;
        let p = tls.params();
        let options = PgConnectOptions::new()
            .host(&p.host)
            .port(p.port)
            .database(&p.database)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(tls.ca_pem().as_bytes().to_vec());
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.clone().username(&p.username).password(&p.password))
            .await?;
        let mut conn = admin.acquire().await?;
        sqlx::raw_sql(
            "CREATE ROLE proof_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
            CREATE ROLE proof_writer LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'fixture-only';
            CREATE ROLE proof_reader LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'fixture-only';
            GRANT CREATE ON DATABASE rss_test TO proof_owner;",
        )
        .execute(&mut *conn)
        .await?;
        for &(schema, migration) in schemas {
            sqlx::raw_sql("SET ROLE proof_owner")
                .execute(&mut *conn)
                .await?;
            sqlx::raw_sql(migration).execute(&mut *conn).await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "RESET ROLE;
                GRANT USAGE ON SCHEMA {schema} TO proof_writer,proof_reader;
                GRANT SELECT ON ALL TABLES IN SCHEMA {schema} TO proof_writer,proof_reader;
                GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {schema} TO proof_writer;"
            )))
            .execute(&mut *conn)
            .await?;
        }
        drop(conn);
        sqlx::raw_sql(
            "CREATE TABLE public.business_changes (id text PRIMARY KEY);
            GRANT SELECT,INSERT ON public.business_changes TO proof_writer",
        )
        .execute(&admin)
        .await?;
        let writer = PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options.username("proof_writer").password("fixture-only"))
            .await?;
        Ok(Self {
            admin,
            writer,
            tls,
            network,
        })
    }

    pub async fn reader(&self) -> anyhow::Result<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(1)
            .connect_with(
                self.writer
                    .connect_options()
                    .as_ref()
                    .clone()
                    .username("proof_reader"),
            )
            .await?)
    }
}

pub async fn prove(
    schemas: &[(&'static str, &'static str)],
    scenario: impl AsyncFnOnce(&Database) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    prove_with(
        schemas,
        async |_| Ok(()),
        async |db, _| scenario(db).await,
        async |_| (),
    )
    .await
}

pub async fn prove_with<T>(
    schemas: &[(&'static str, &'static str)],
    prepare: impl AsyncFnOnce(&Database) -> anyhow::Result<T>,
    scenario: impl AsyncFnOnce(&Database, &T) -> anyhow::Result<()>,
    close: impl AsyncFnOnce(T),
) -> anyhow::Result<()> {
    let (db, resource) = tokio::time::timeout(Duration::from_secs(65), async {
        let db = Database::install(schemas).await?;
        let resource = prepare(&db).await?;
        Ok::<_, anyhow::Error>((db, resource))
    })
    .await
    .context("PG preparation timed out")?
    .context("PG preparation failed")?;
    let behavior = tokio::time::timeout(Duration::from_secs(40), scenario(&db, &resource))
        .await
        .context("PG behavior timed out")
        .and_then(|result| result.context("PG behavior failed"));
    let cleanup = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(close(resource), db.writer.close(), db.admin.close());
    })
    .await;
    if cleanup.is_err() {
        behavior.context("PG cleanup also timed out")?;
        anyhow::bail!("PG cleanup timed out");
    }
    behavior
}

pub async fn begin(pool: &PgPool, tenant: &str) -> anyhow::Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true), set_config('statement_timeout','15000',true), set_config('lock_timeout','12000',true)")
        .bind(tenant).execute(&mut *tx).await?;
    Ok(tx)
}

pub async fn count(pool: &PgPool, sql: &'static str) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(sql).fetch_one(pool).await?)
}
