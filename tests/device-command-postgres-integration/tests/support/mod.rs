mod volume;
pub use volume::seed_rows;
mod publish;
use super::{fence_fixture, pg_clock::TestClock};
use anyhow::{Context, Result};
use futures::{FutureExt, future::BoxFuture};
pub use publish::publish;
use rss_device_command::*;
use rss_device_command_postgres::{CommandClock, PgStore};
use rss_request_context::TenantId;
use rss_transactional_messaging::{
    fence::{Epoch, ExecutionBinding},
    message::*,
    outbox::*,
    policy::*,
    transaction::LocalTxAttempt,
};
use rss_transactional_messaging_postgres::*;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{sync::Arc, time::Duration};

pub const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
pub const OTHER: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d480";
pub const DOMAIN: &str = "device-tests";
pub const DEVICE: &str = "550e8400-e29b-41d4-a716-446655440000";
pub const PEER_DEVICE: &str = "550e8400-e29b-41d4-a716-446655440001";

pub fn scope(tenant: &str, device: &str) -> Result<Scope> {
    Ok(Scope::new(
        TenantId::parse(tenant)?,
        DeviceId::parse(device)?,
    ))
}
pub fn binding(s: Scope) -> Result<ExecutionBinding> {
    Ok(ExecutionBinding::new(
        fence_fixture::storage(),
        s.tenant(),
        Epoch::new(1)?,
    ))
}
pub fn deadline() -> OperationDeadline {
    OperationDeadline::from_remaining(Duration::from_secs(10))
}
pub fn spec(name: &str, s: Scope, coordinate: Coordinate) -> Result<CommandSpec> {
    Ok(CommandSpec::new(
        s,
        CommandId::parse(name)?,
        coordinate,
        StateDigest::from_bytes([7; 32]),
        i64::MAX,
    ))
}
pub fn direct() -> Delivery {
    Delivery::Direct {
        content_digest: ContentDigest::from_bytes([4; 32]),
    }
}
pub fn message(
    name: &str,
    s: Scope,
    domain: &str,
    bytes: &[u8],
) -> Result<PendingMessage<Vec<u8>>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    Ok(PendingMessage::new(MessageEnvelope::new(
        MessageId::parse(name)?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                s.tenant(),
                Timepoint::try_from(1_i64)?,
                MessagingDomain::parse(domain)?,
                MessageRoute::parse("device")?,
                ContractIdentity::new(
                    ContractId::parse("device.command")?,
                    ContractVersion::from_major(1)?,
                    SchemaDigest::parse(&format!("sha256:{}", "a".repeat(64)))?,
                ),
            ),
            MessageMetadataExtensions::default(),
        ),
        bytes.to_vec(),
    )))
}

pub struct Caller {
    pub runtime: Arc<PgRuntime>,
    pub store: Arc<PgStore>,
    pub writer: PgOutboxWriter,
}
impl Caller {
    pub async fn connect(
        pg: &testkit::DedicatedPg,
        login: &str,
        domain: &str,
        page: BatchLimit,
    ) -> Result<Self> {
        let p = pg.params();
        let config = PgConfig::new(
            &p.host,
            p.port,
            &p.database,
            login,
            PgPassword::new("fixture-only"),
            PgPrivateCa::from_pem(pg.ca_pem().as_bytes().to_vec())?,
        );
        let runtime =
            Arc::new(PgRuntime::connect(config, TestClock, fence_fixture::storage()).await?);
        let writer = PgOutboxWriter::new(runtime.clone(), MessagingDomain::parse(domain)?);
        let w = writer.clone();
        let store = runtime
            .local_tx(binding(scope(TENANT, DEVICE)?)?, deadline(), move |tx| {
                Box::pin(async move { PgStore::new(tx, w, CommandClock::Postgres, page).await })
            })
            .await
            .into_result()?;
        Ok(Self {
            runtime,
            store: Arc::new(store),
            writer,
        })
    }
    pub async fn attempt<T: Send>(
        &self,
        s: Scope,
        action: impl for<'a> FnOnce(
            Arc<PgStore>,
            &'a mut PgTransaction<'_>,
        ) -> BoxFuture<'a, Result<T, PgError>>
        + Send,
    ) -> Result<LocalTxAttempt<T, PgError>> {
        let store = self.store.clone();
        Ok(self
            .runtime
            .local_tx(binding(s)?, deadline(), move |tx| action(store, tx))
            .await)
    }
    pub async fn initialize(&self, s: Scope, c: Coordinate) -> Result<()> {
        Ok(self
            .attempt(s, move |store, tx| {
                Box::pin(async move { store.initialize(tx, s, c).await })
            })
            .await?
            .into_result()?)
    }
    pub async fn queue(
        &self,
        name: &str,
        s: Scope,
        c: Coordinate,
        delivery: Delivery,
    ) -> Result<Command> {
        let spec = spec(name, s, c)?;
        Ok(self
            .attempt(s, move |store, tx| {
                Box::pin(async move { store.queue(tx, spec, delivery).await })
            })
            .await?
            .into_result()?)
    }
    pub async fn load(&self, name: &str, s: Scope) -> Result<Option<Command>> {
        let id = CommandId::parse(name)?;
        Ok(self
            .attempt(s, move |store, tx| {
                Box::pin(async move { store.load(tx, s, &id).await })
            })
            .await?
            .into_result()?)
    }
    pub async fn exact(&self, s: Scope, names: &[&str]) -> Result<Vec<Option<Command>>> {
        let ids = names
            .iter()
            .map(|s| CommandId::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        let page = ExactCommandIds::new(&ids)?;
        let store = self.store.clone();
        Ok(self
            .runtime
            .local_tx_with_context(binding(s)?, deadline(), page, move |page, tx| {
                Box::pin(async move { store.recover_exact(tx, s, *page).await })
            })
            .await
            .into_result()?)
    }
}

pub struct Db<'a> {
    pub pg: &'a testkit::DedicatedPg,
    pub owner: PgPool,
    pub caller: Caller,
}
async fn install(pg: &testkit::DedicatedPg) -> Result<PgPool> {
    let p = pg.params();
    let owner = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(
            PgConnectOptions::new()
                .host(&p.host)
                .port(p.port)
                .database(&p.database)
                .username(&p.username)
                .password(&p.password)
                .options([
                    ("rss.tenant_id", TENANT),
                    ("rss.storage_target", "01010101010101010101010101010101"),
                    ("rss.storage_lineage", "02020202020202020202020202020202"),
                    ("rss.execution_epoch", "1"),
                ])
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec()),
        )
        .await?;
    let mut tx = owner.begin().await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS;
            CREATE ROLE device_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
            CREATE ROLE device_runtime LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'fixture-only';
            DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO device_owner',current_database()); END $$;")
            .execute(&mut *tx).await?;
    sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql("SET LOCAL ROLE device_owner")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(rss_device_command_postgres::MIGRATION_SQL)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql("RESET ROLE").execute(&mut *tx).await?;
    grant(&mut tx, "device_runtime").await?;
    tx.commit().await?;
    fence_fixture::provision(&owner).await?;
    Ok(owner)
}
pub async fn grant(conn: &mut sqlx::PgConnection, login: &str) -> Result<()> {
    grant_consumer(conn, login).await?;
    let role = format!("\"{}\"", login.replace('"', "\"\""));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("GRANT USAGE ON SCHEMA rss_device_command TO {role};
        GRANT SELECT ON ALL TABLES IN SCHEMA rss_device_command TO {role};
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_device_command TO {role};
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO {role}")))
        .execute(conn).await?;
    Ok(())
}
fn combine(first: Result<()>, cleanup: Result<()>) -> Result<()> {
    match (first, cleanup) {
        (Err(e), Err(c)) => Err(e.context(format!("additional cleanup failure: {c:#}"))),
        (Err(e), _) | (_, Err(e)) => Err(e),
        _ => Ok(()),
    }
}
pub async fn run(scenario: impl AsyncFnOnce(&Db<'_>) -> Result<()>) -> Result<()> {
    with_database(async |pg, owner, end| {
        let caller = tokio::time::timeout_at(
            end,
            Caller::connect(pg, "device_runtime", DOMAIN, BatchLimit::new(1)?),
        )
        .await
        .context("PG caller preparation timed out")?
        .context("PG caller preparation")?;
        let db = Db {
            pg,
            owner: owner.clone(),
            caller,
        };
        let behavior = tokio::time::timeout(Duration::from_secs(40), Box::pin(scenario(&db)))
            .await
            .context("PG behavior timed out")
            .and_then(|r| r.context("PG behavior"));
        let close = tokio::time::timeout(Duration::from_secs(4), db.caller.runtime.close())
            .await
            .context("PG runtime cleanup");
        combine(behavior, close)
    })
    .await
}
pub async fn with_database(
    scenario: impl AsyncFnOnce(&testkit::DedicatedPg, &PgPool, tokio::time::Instant) -> Result<()>,
) -> Result<()> {
    #[allow(
        clippy::disallowed_methods,
        reason = "Shared preparation deadline for container and schema"
    )]
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    let cleanup = Duration::from_secs(8);
    let pg = testkit::dedicated_postgres_tls("device-command", "device-command", end, cleanup)
        .await
        .context("PG preparation")?;
    let work = std::panic::AssertUnwindSafe(async {
        let owner = tokio::time::timeout_at(end, install(&pg))
            .await
            .context("PG preparation timed out")?
            .context("PG preparation")?;
        let result = scenario(&pg, &owner, end).await;
        let close = tokio::time::timeout(Duration::from_secs(4), owner.close())
            .await
            .context("PG pool cleanup");
        combine(result, close)
    })
    .catch_unwind()
    .await;
    let removed = tokio::time::timeout(cleanup, pg.remove())
        .await
        .context("PG container cleanup timed out")
        .and_then(|r| r.context("PG container cleanup"));
    match work {
        Ok(r) => combine(r, removed),
        Err(panic) => {
            if let Err(e) = removed {
                eprintln!("{e:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}

/// Keep transaction certainty and the adapter's redacted cause in failure output.
pub fn failed_as<T>(
    attempt: LocalTxAttempt<T, PgError>,
    expected: &str,
    scenario: &str,
) -> Result<rss_transactional_messaging::transaction::LocalTxFailure<PgError>> {
    let failure = attempt
        .into_result()
        .err()
        .with_context(|| format!("{scenario}: expected {expected}, got committed"))?;
    let actual = failure.as_attempt().fold(
        |_| "committed",
        |_| "not-started",
        |_| "rolled-back",
        |_| "rollback-failed",
        |_| "commit-unknown",
        |_| "fenced",
    );
    anyhow::ensure!(
        actual == expected,
        "{scenario}: expected {expected}, got {failure} ({:?})",
        failure.error().kind()
    );
    Ok(failure)
}
