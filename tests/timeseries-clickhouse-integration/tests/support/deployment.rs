use anyhow::Context;
use futures::FutureExt;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{sync::Arc, time::Duration};
use tokio::sync::oneshot;
pub const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
pub const OTHER: &str = "11111111-1111-4111-8111-111111111111";
const ROLES: &str = "CREATE ROLE ch_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE ch_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE ch_guard LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; GRANT CREATE ON DATABASE rss_test TO ch_owner;";
const GRANTS: &str = "GRANT USAGE ON SCHEMA rss_ts_ch TO ch_runtime,ch_guard; GRANT SELECT ON rss_ts_ch.installation TO ch_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON rss_ts_ch.namespaces,rss_ts_ch.definitions,rss_ts_ch.streams,rss_ts_ch.batches,rss_ts_ch.identities,rss_ts_ch.attempts,rss_ts_ch.fences,rss_ts_ch.plans,rss_ts_ch.summaries,rss_ts_ch.ranges TO ch_runtime; GRANT SELECT ON rss_ts_ch.active_attempts,rss_ts_ch.guard_identity TO ch_guard;";
pub struct Deployment<'a> {
    pub ch: &'a testkit::ClickHouseFixture,
    pub pg: &'a testkit::PgTlsFixture,
}

// ContainerAsync's Drop can block on Docker even after a cancelled startup or rm.
// Keep all last container handles on the worker so the caller can time-bound its receipt.
type Ready = (
    Arc<testkit::PgTlsFixture>,
    Arc<testkit::ClickHouseFixture>,
    PgPool,
);

async fn server_worker(
    name: String,
    ready: oneshot::Sender<anyhow::Result<Ready>>,
    mut stop: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let mut bridge = None;
    let mut pg = None;
    let mut ch = None;
    let mut admin = None;
    let pg_name = format!("{name}-pg");
    let prepare = async {
        let network = bridge.insert(testkit::bridge_network(&name).await?);
        let postgres = pg.insert(Arc::new(
            testkit::postgres_tls(
                testkit::NetworkAttachment {
                    network: network.name(),
                    dns_name: &pg_name,
                },
                testkit::PgTlsServerIdentity::MatchingHost,
            )
            .await?,
        ));
        let p = postgres.params();
        let base = PgConnectOptions::new()
            .host(&p.host)
            .port(p.port)
            .database(&p.database)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(postgres.ca_pem().as_bytes().to_vec());
        let pool = admin.insert(
            PgPoolOptions::new()
                .max_connections(4)
                .connect_with(base.clone().username(&p.username).password(&p.password))
                .await?,
        );
        let instance: String = sqlx::query_scalar("SELECT gen_random_uuid()::text")
            .fetch_one(&*pool)
            .await?;
        let installation = schema(&instance).await?;
        install_control(pool, &installation.control, &instance).await?;
        let server = ch.insert(Arc::new(
            testkit::clickhouse_tls(
                testkit::NetworkAttachment {
                    network: network.name(),
                    dns_name: &name,
                },
                &pg_name,
                postgres.ca_pem(),
            )
            .await?,
        ));
        install_data(server, &installation.clickhouse).await?;
        anyhow::Ok((postgres.clone(), server.clone(), pool.clone()))
    };
    tokio::select! {
        biased;
        _ = &mut stop => {}
        result = prepare => {
            let acquired = result.is_ok();
            if ready.send(result).is_ok() && acquired { let _ = stop.await; }
        }
    }
    if let Some(pool) = admin {
        pool.close().await;
    }
    let ch = match ch {
        Some(c) => {
            Arc::try_unwrap(c)
                .map_err(|_| anyhow::anyhow!("CH handle retained"))?
                .remove()
                .await
        }
        None => Ok(()),
    };
    let pg = match pg {
        Some(p) => {
            Arc::try_unwrap(p)
                .map_err(|_| anyhow::anyhow!("PG handle retained"))?
                .remove()
                .await
        }
        None => Ok(()),
    };
    let bridge = bridge.map(testkit::BridgeNetwork::remove).transpose();
    anyhow::ensure!(
        ch.is_ok() && pg.is_ok() && bridge.is_ok(),
        "resource removal: CH {ch:?}, PG {pg:?}, bridge {bridge:?}"
    );
    Ok(())
}

pub async fn run(
    name: &str,
    scenario: impl AsyncFnOnce(&Deployment<'_>, &PgPool) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let (ready, mut started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let (done, cleaned) = oneshot::channel();
    let name = name.to_owned();
    let handle = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("clickhouse-fixture".into())
        .spawn(move || {
            let _ = done.send(handle.block_on(server_worker(name, ready, stopped)));
        })?;
    let prepared = tokio::time::timeout(Duration::from_secs(540), &mut started)
        .await
        .context("PG/CH preparation timed out")
        .and_then(|r| r.context("fixture worker exited during preparation"))
        .and_then(|r| r.context("PG/CH preparation failed"));
    drop(started);
    let result = match prepared {
        Ok((pg, ch, admin)) => {
            let deployment = Deployment { pg: &pg, ch: &ch };
            std::panic::AssertUnwindSafe(Box::pin(scenario(&deployment, &admin)))
                .catch_unwind()
                .await
                .map_err(|_| anyhow::anyhow!("fixture coordinator panicked"))
                .and_then(|r| r)
        }
        Err(e) => Err(e),
    };
    drop(stop);
    let cleanup = tokio::time::timeout(Duration::from_secs(35), cleaned)
        .await
        .context("PG/CH cleanup timed out")
        .and_then(|r| r.context("fixture worker exited during cleanup"))
        .and_then(|r| r);
    finish(result, cleanup, "PG/CH physical cleanup")
}
pub fn finish(
    result: anyhow::Result<()>,
    cleanup: anyhow::Result<()>,
    phase: &str,
) -> anyhow::Result<()> {
    match (result, cleanup) {
        (Err(e), Err(clean)) => Err(e.context(format!("{phase} also failed: {clean:#}"))),
        (r, Ok(())) => r,
        (Ok(()), Err(e)) => Err(e.context(phase.to_owned())),
    }
}
pub async fn behavior(
    call: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    std::panic::AssertUnwindSafe(tokio::time::timeout(Duration::from_secs(150), call))
        .catch_unwind()
        .await
        .map_err(|_| anyhow::anyhow!("PG/CH behavior assertion panicked"))
        .and_then(|r| r.context("PG/CH behavior timed out"))
        .and_then(|r| r.context("PG/CH behavior failed"))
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
