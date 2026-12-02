//! Fresh component installation per nextest process; only setup and inspection use the owner.
use anyhow::{Context, Result};
use rss_examples::recovery::Timer;
use rss_request_context::TenantId;
use rss_transactional_messaging::{
    fence::{Epoch, ExecutionBinding},
    message::*,
    policy::DeliveryBudget,
};
use rss_transactional_messaging_postgres::{
    MIGRATION_SQL, PgConfig, PgPassword, PgPrivateCa, PgRuntime, grant_consumer,
};
use sqlx::{
    PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{sync::Arc, time::Duration};

#[path = "../../../fixtures/message_fence.rs"]
mod fence;
pub const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
pub const OTHER: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d480";

pub struct Db {
    pub owner: PgPool,
    pub writer: PgPool,
    pub worker: PgPool,
    pub config: PgConfig,
}

pub fn binding(epoch: i64) -> Result<ExecutionBinding> {
    Ok(ExecutionBinding::new(
        fence::storage(),
        TenantId::parse(TENANT)?,
        Epoch::new(epoch)?,
    ))
}

pub fn budget() -> Result<DeliveryBudget> {
    Ok(DeliveryBudget::new(
        Duration::from_secs(20),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )?)
}

impl Db {
    pub async fn runtime(&self, binding: ExecutionBinding) -> Result<Arc<PgRuntime>> {
        Ok(Arc::new(
            PgRuntime::connect(self.config.clone(), Timer, binding.storage()).await?,
        ))
    }
}

pub fn message(id: &str, tenant: &str, key: Option<&str>) -> Result<MessageEnvelope<Vec<u8>>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    Ok(MessageEnvelope::new(
        MessageId::parse(id)?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                TenantId::parse(tenant)?,
                Timepoint::try_from(1)?,
                MessagingDomain::parse("orders")?,
                MessageRoute::parse("created")?,
                ContractIdentity::new(
                    ContractId::from_static("orders.created"),
                    ContractVersion::from_static_major(1),
                    SchemaDigest::from_static(
                        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ),
                ),
            ),
            MessageMetadataExtensions::new(
                None,
                key.map(PartitionKey::parse).transpose()?,
                None,
                Default::default(),
            ),
        ),
        vec![0, 255],
    ))
}

pub async fn prepare(c: &mut PgConnection, domain: &str, key: &str) -> Result<()> {
    sqlx::query("SELECT rss_transactional_messaging.prepare_outbox_partitions($1)")
        .bind(serde_json::json!([[domain, key]]))
        .execute(c)
        .await?;
    Ok(())
}

pub async fn append(
    c: &mut PgConnection,
    bytes: &[u8],
    trace: Option<&str>,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT rss_transactional_messaging.append_outbox($1,$2)")
        .bind(bytes)
        .bind(serde_json::json!({"trace":trace,"tenant_authority":null}))
        .fetch_one(c)
        .await
}

pub async fn seed(db: &Db, id: &str, key: Option<&str>, binding: ExecutionBinding) -> Result<()> {
    let m = message(id, &binding.tenant().to_string(), key)?;
    let mut tx = db.writer.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.execution_epoch',$2,true),set_config('rss.storage_target',$3,true),set_config('rss.storage_lineage',$4,true)")
        .bind(binding.tenant().to_string()).bind(binding.epoch().get().to_string())
        .bind(hex(&binding.storage().target())).bind(hex(&binding.storage().lineage())).execute(&mut *tx).await?;
    if let Some(k) = key {
        prepare(&mut tx, "orders", k).await?;
    }
    anyhow::ensure!(
        append(&mut tx, &m.canonical_bytes(), None).await? == "inserted",
        "fixture message already present"
    );
    tx.commit().await?;
    Ok(())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Copy)]
pub enum Encoding {
    Utf8,
    Latin1,
}

impl Db {
    async fn install(pg: &testkit::PgTlsFixture, encoding: Encoding) -> Result<Self> {
        let p = pg.params();
        let mut opts = PgConnectOptions::new()
            .host(&p.host)
            .port(p.port)
            .database(&p.database)
            .username(&p.username)
            .password(&p.password)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec())
            .options([
                ("rss.tenant_id", TENANT),
                ("rss.storage_target", "01010101010101010101010101010101"),
                ("rss.storage_lineage", "02020202020202020202020202020202"),
                ("rss.execution_epoch", "1"),
            ]);
        let pool = || {
            PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(5))
        };
        let database = match encoding {
            Encoding::Utf8 => p.database.as_str(),
            Encoding::Latin1 => {
                let admin = pool().connect_with(opts.clone()).await?;
                sqlx::raw_sql("CREATE DATABASE wire_latin1 TEMPLATE template0 ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C'").execute(&admin).await?;
                sqlx::raw_sql("ALTER DATABASE wire_latin1 SET standard_conforming_strings=off")
                    .execute(&admin)
                    .await?;
                admin.close().await;
                "wire_latin1"
            }
        };
        opts = opts.database(database);
        let owner = pool().connect_with(opts.clone()).await?;
        sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; CREATE ROLE r5_writer LOGIN PASSWORD 'fixture-only' NOBYPASSRLS").execute(&owner).await?;
        sqlx::raw_sql(MIGRATION_SQL).execute(&owner).await?;
        sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO r5_writer;
            GRANT SELECT ON rss_transactional_messaging.policy,rss_transactional_messaging.outbox TO r5_writer;
            GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO r5_writer").execute(&owner).await?;
        fence::provision(&owner).await?;
        let mut tx = owner.begin().await?;
        sqlx::raw_sql("CREATE ROLE r5_consumer LOGIN PASSWORD 'fixture-only' NOBYPASSRLS")
            .execute(&mut *tx)
            .await?;
        grant_consumer(&mut tx, "r5_consumer").await?;
        tx.commit().await?;
        let config = PgConfig::new(
            &p.host,
            p.port,
            database,
            "r5_consumer",
            PgPassword::new("fixture-only"),
            PgPrivateCa::from_pem(pg.ca_pem().as_bytes().to_vec())?,
        );
        let role =
            |name| pool().connect_lazy_with(opts.clone().username(name).password("fixture-only"));
        Ok(Self {
            owner,
            writer: role("r5_writer"),
            worker: role("r5_consumer"),
            config,
        })
    }
}

pub async fn run(encoding: Encoding, scenario: impl AsyncFnOnce(&Db) -> Result<()>) -> Result<()> {
    use futures::FutureExt;
    let mut network = None;
    let mut pg = None;
    let work = std::panic::AssertUnwindSafe(async {
        let db = tokio::time::timeout(Duration::from_secs(300), async {
            let bridge = network.insert(testkit::bridge_network("messaging-pg").await?);
            let fixture = pg.insert(
                testkit::postgres_tls(
                    testkit::NetworkAttachment {
                        network: bridge.name(),
                        dns_name: "messaging-pg",
                    },
                    testkit::PgTlsServerIdentity::MatchingHost,
                )
                .await?,
            );
            Db::install(fixture, encoding).await
        })
        .await
        .context("PG preparation timed out")?
        .context("PG preparation")?;
        let behavior = tokio::time::timeout(Duration::from_secs(120), Box::pin(scenario(&db)))
            .await
            .context("PG behavior timed out")
            .and_then(|r| r.context("PG behavior"));
        let pools = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(db.owner.close(), db.writer.close(), db.worker.close());
        })
        .await
        .context("PG pool cleanup timed out");
        preserve_result(behavior, pools)
    })
    .catch_unwind()
    .await;
    // ContainerAsync::drop waits synchronously. A detached OS thread lets the launcher
    // finish label cleanup after a timeout, even on a current-thread Tokio runtime.
    let cleanup = teardown(Duration::from_secs(20), move || {
        drop(pg);
        drop(network)
    })
    .await;
    match work {
        Ok(result) => preserve_result(result, cleanup),
        Err(panic) => {
            if let Err(error) = cleanup {
                eprintln!("fixture cleanup after panic: {error:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}

fn preserve_result(primary: Result<()>, cleanup: Result<()>) -> Result<()> {
    match (primary, cleanup) {
        (Err(first), Err(additional)) => {
            Err(first.context(format!("fixture cleanup also failed: {additional:#}")))
        }
        (Ok(()), result) | (result, Ok(())) => result,
    }
}

async fn teardown(budget: Duration, release: impl FnOnce() + Send + 'static) -> Result<()> {
    let runtime = tokio::runtime::Handle::current();
    let (done, waiter) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("messaging-pg-teardown".into())
        .spawn(move || {
            let _entered = runtime.enter();
            release();
            let _ = done.send(());
        })?;
    tokio::time::timeout(budget, waiter)
        .await
        .context("PG container/network cleanup timed out; launcher will sweep")?
        .context("PG cleanup worker exited")
}
