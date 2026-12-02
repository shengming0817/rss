/* rss-ci
[[risk_group]]
id = "saga-postgres.consumer"
owner_package = "rss-saga-postgres"
owns_containers = true
*/
mod examples;
use rss_saga_postgres::MIGRATION_SQL;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
async fn provision(fixture: &testkit::PgTlsFixture) -> anyhow::Result<PgPool> {
    let params = fixture.params();
    let base = PgConnectOptions::new()
        .host(&params.host)
        .port(params.port)
        .database(&params.database)
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(fixture.ca_pem().as_bytes().to_vec());
    let owner = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(base.username(&params.username).password(&params.password))
        .await?;
    sqlx::raw_sql("CREATE ROLE saga_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE saga_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; GRANT CREATE ON DATABASE rss_test TO saga_owner;").execute(&owner).await?;
    let mut migration = owner.acquire().await?;
    sqlx::raw_sql("SET ROLE saga_owner")
        .execute(&mut *migration)
        .await?;
    sqlx::raw_sql(MIGRATION_SQL)
        .execute(&mut *migration)
        .await?;
    sqlx::raw_sql("RESET ROLE; GRANT USAGE ON SCHEMA rss_saga TO saga_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_saga TO saga_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_saga TO saga_runtime;").execute(&mut *migration).await?;
    drop(migration);
    Ok(owner)
}
