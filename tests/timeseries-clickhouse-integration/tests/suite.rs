/* rss-ci
[[risk_group]]
id = "timeseries-clickhouse.consumer"
owner_package = "rss-timeseries-clickhouse"
owns_containers = true
*/
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const OTHER: &str = "11111111-1111-4111-8111-111111111111";
const ROLES: &str = "CREATE ROLE ch_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE ch_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE ch_guard LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; GRANT CREATE ON DATABASE rss_test TO ch_owner;";
const GRANTS: &str = "GRANT USAGE ON SCHEMA rss_ts_ch TO ch_runtime,ch_guard; GRANT SELECT ON rss_ts_ch.installation TO ch_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON rss_ts_ch.namespaces,rss_ts_ch.definitions,rss_ts_ch.streams,rss_ts_ch.batches,rss_ts_ch.identities,rss_ts_ch.attempts,rss_ts_ch.fences,rss_ts_ch.plans,rss_ts_ch.summaries,rss_ts_ch.ranges TO ch_runtime; GRANT SELECT ON rss_ts_ch.active_attempts,rss_ts_ch.guard_identity TO ch_guard;";
struct Fixture {
    ch: testkit::ClickHouseFixture,
    pg: testkit::PgTlsFixture,
    _network: testkit::BridgeNetwork,
}
impl Fixture {
    async fn new(name: &str) -> anyhow::Result<Self> {
        let network = testkit::bridge_network(name).await?;
        let pg_name = format!("{name}-pg");
        let pg = testkit::postgres_tls(
            testkit::NetworkAttachment {
                network: network.name(),
                dns_name: &pg_name,
            },
            testkit::PgTlsServerIdentity::MatchingHost,
        )
        .await?;
        let p = pg.params();
        let base = PgConnectOptions::new()
            .host(&p.host)
            .port(p.port)
            .database(&p.database)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec());
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(base.username(&p.username).password(&p.password))
            .await?;
        let instance: String = sqlx::query_scalar("SELECT gen_random_uuid()::text")
            .fetch_one(&admin)
            .await?;
        let installation = schema(&instance).await?;
        Self::install_control(&admin, &installation.control, &instance).await?;
        let ch = testkit::clickhouse_tls(
            testkit::NetworkAttachment {
                network: network.name(),
                dns_name: name,
            },
            &pg_name,
            pg.ca_pem(),
        )
        .await?;
        Self::install_data(&ch, &installation.clickhouse).await?;
        admin.close().await;
        Ok(Self {
            ch,
            pg,
            _network: network,
        })
    }
    async fn install_control(admin: &PgPool, control: &str, instance: &str) -> anyhow::Result<()> {
        sqlx::raw_sql(ROLES).execute(admin).await?;
        let mut owner = admin.acquire().await?;
        sqlx::query("SET ROLE ch_owner")
            .execute(&mut *owner)
            .await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(control))
            .execute(&mut *owner)
            .await?;
        // External fresh-install owner binds both stores before granting runtime access.
        sqlx::query("UPDATE rss_ts_ch.installation SET id=$1::text::uuid")
            .bind(instance)
            .execute(&mut *owner)
            .await?;
        sqlx::raw_sql(GRANTS).execute(&mut *owner).await?;
        sqlx::query("RESET ROLE").execute(&mut *owner).await?;
        drop(owner);
        Ok(())
    }
    async fn install_data(
        ch: &testkit::ClickHouseFixture,
        statements: &[String],
    ) -> anyhow::Result<()> {
        for sql in statements {
            ch.sql(sql).await?;
        }
        ch.sql("CREATE USER ch_reader IDENTIFIED WITH sha256_password BY 'fixture-only'; CREATE USER ch_other IDENTIFIED WITH sha256_password BY 'fixture-only'; CREATE USER ch_writer IDENTIFIED WITH sha256_password BY 'fixture-only'; CREATE USER ch_maint IDENTIFIED WITH sha256_password BY 'fixture-only'; GRANT SELECT ON rss_ts_ch.installation TO ch_reader,ch_other,ch_writer,ch_maint; GRANT SELECT ON rss_ts_ch.raw TO ch_reader,ch_other,ch_maint; GRANT SELECT ON rss_ts_ch.summaries TO ch_reader,ch_other,ch_maint; GRANT SELECT ON rss_ts_ch.active_attempts TO ch_writer; GRANT SELECT ON rss_ts_ch.guard_identity TO ch_writer; GRANT INSERT ON rss_ts_ch.raw TO ch_writer; GRANT INSERT ON rss_ts_ch.summaries TO ch_writer; GRANT CREATE TEMPORARY TABLE ON *.* TO ch_writer; GRANT ALTER DELETE ON rss_ts_ch.raw TO ch_maint; GRANT ALTER DELETE ON rss_ts_ch.summaries TO ch_maint; GRANT SELECT ON system.* TO ch_maint; GRANT SHOW ACCESS ON *.* TO ch_maint; GRANT SHOW COLUMNS ON rss_ts_ch.* TO ch_maint; GRANT KILL QUERY ON *.* TO ch_maint;").await?;
        for table in ["raw", "summaries"] {
            ch.sql(&format!("CREATE ROW POLICY tenant_{table} ON rss_ts_ch.{table} USING tenant='{TENANT}' TO ch_reader; CREATE ROW POLICY other_{table} ON rss_ts_ch.{table} USING tenant='{OTHER}' TO ch_other; CREATE ROW POLICY maintain_{table} ON rss_ts_ch.{table} USING 1 TO ch_maint,default;")).await?;
        }
        Ok(())
    }
}
#[derive(serde::Deserialize)]
struct Schema {
    control: String,
    clickhouse: Vec<String>,
}
async fn schema(instance: &str) -> anyhow::Result<Schema> {
    match std::env::var("RSS_CH_SCHEMA") {
        Ok(binary) => {
            use tokio::io::AsyncWriteExt;
            let mut child = tokio::process::Command::new(&binary)
                .kill_on_drop(true)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            let mut stdin = child.stdin.take().ok_or_else(|| anyhow::anyhow!("stdin"))?;
            stdin.write_all(&serde_json::to_vec(instance)?).await?;
            drop(stdin);
            let output =
                tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await??;
            anyhow::ensure!(
                output.status.success() && output.stdout.len() < 131072,
                "schema consumer failed"
            );
            eprintln!("external-provider-consumer PASS {binary}");
            Ok(serde_json::from_slice(&output.stdout)?)
        }
        Err(std::env::VarError::NotPresent) => Ok(Schema {
            control: rss_timeseries_clickhouse::CONTROL_SQL.into(),
            clickhouse: rss_timeseries_clickhouse::installation_sql(instance)?,
        }),
        Err(e) => Err(e.into()),
    }
}
mod examples {
    use super::*;
    #[tokio::test]
    async fn example_consumer() -> anyhow::Result<()> {
        let f = Fixture::new("ch-example").await?;
        let mut input = testkit::example_process::pg_input(&f.pg, "ch_runtime", TENANT);
        input["endpoint"] = serde_json::json!(f.ch.endpoint());
        input["ch_ca"] = serde_json::json!(f.ch.ca_pem());
        input["reader"] = serde_json::json!("ch_reader");
        input["other_tenant"] = serde_json::json!(OTHER);
        input["other_reader"] = serde_json::json!("ch_other");
        input["writer"] = serde_json::json!("ch_writer");
        input["maintenance"] = serde_json::json!("ch_maint");
        input["ch_password"] = serde_json::json!("fixture-only");
        input["cursor_key"] = serde_json::to_value([42; 32])?;
        match std::env::var("RSS_CH_EXAMPLE") {
            Ok(binary) => {
                testkit::example_process::run_binary(&binary, &input, Duration::from_secs(90))
                    .await?;
                eprintln!("external-provider-consumer PASS {binary}");
            }
            Err(std::env::VarError::NotPresent) => {
                rss_examples::timeseries_clickhouse::run(serde_json::from_value(input)?).await?
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}
