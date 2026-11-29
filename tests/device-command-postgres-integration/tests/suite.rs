mod callers;
mod examples;
use rss_examples::device_command::compose;
use rss_request_context::{Clock, Deadline, ExecutionTimer};
mod crash;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
mod measure;
mod scenarios;
use rss_device_command::*;
use rss_device_command_postgres::{CallerRoles, PgStore};
use rss_request_context::TenantId;
use rss_transactional_messaging::{message::*, outbox::*, policy::*, transaction::LocalTxAttempt};
use rss_transactional_messaging_postgres::{
    PgConfig, PgError, PgOutboxStore, PgPassword, PgPrivateCa, PgRuntime,
};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{sync::Arc, time::Duration};
const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const OTHER: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d478";
#[derive(Clone)]
struct Timer;
impl Timer {
    #[allow(clippy::disallowed_methods)]
    // reason: concrete test clock is the injection boundary.
    fn new() -> Self {
        Self
    }
}
impl Clock for Timer {
    #[allow(clippy::disallowed_methods)]
    // reason: concrete test clock implements the injected monotonic source.
    fn now(&self) -> std::time::Instant {
        tokio::time::Instant::now().into_std()
    }
}
impl ExecutionTimer for Timer {
    async fn sleep_until(&self, deadline: Deadline) {
        tokio::task::unconstrained(async move {
            tokio::time::sleep(deadline.remaining(self.now()).unwrap_or_default()).await;
        })
        .await;
    }
}
fn budget() -> anyhow::Result<OperationDeadline> {
    let timer = Timer::new();
    Ok(OperationDeadline::from_cutoff(
        Deadline::from_timeout(&timer, Duration::from_secs(10))?,
        &timer,
    ))
}
fn scope(tenant: &str) -> anyhow::Result<Scope> {
    Ok(Scope::new(
        TenantId::parse(tenant)?,
        DeviceId::parse("550e8400-e29b-41d4-a716-446655440000")?,
    ))
}
fn spec(name: &str, s: Scope, coordinate: Coordinate) -> anyhow::Result<CommandSpec> {
    Ok(CommandSpec::new(
        s,
        CommandId::parse(name)?,
        coordinate,
        StateDigest::from_bytes([7; 32]),
        i64::MAX,
    ))
}
fn message(name: &str, tenant: TenantId) -> anyhow::Result<PendingMessage<Vec<u8>>> {
    message_in_domain(name, tenant, "device-tests")
}
fn message_in_domain(
    name: &str,
    tenant: TenantId,
    domain: &str,
) -> anyhow::Result<PendingMessage<Vec<u8>>> {
    message_with_partition(name, tenant, domain, None)
}
fn message_with_partition(
    name: &str,
    tenant: TenantId,
    domain: &str,
    key: Option<PartitionKey>,
) -> anyhow::Result<PendingMessage<Vec<u8>>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    Ok(PendingMessage::new(MessageEnvelope::new(
        MessageId::parse(&format!("dispatch.{name}"))?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                tenant,
                Timepoint::try_from(1_i64)?,
                MessagingDomain::parse(domain)?,
                MessageRoute::parse("dispatch")?,
                ContractIdentity::new(
                    ContractId::parse("device.dispatch")?,
                    ContractVersion::from_major(1)?,
                    SchemaDigest::parse(&format!("sha256:{}", "a".repeat(64)))?,
                ),
            ),
            MessageMetadataExtensions::new(None, key, None, Default::default()),
        ),
        vec![1, 2, 3],
    )))
}
fn committed<T>(attempt: LocalTxAttempt<T, PgError>) -> anyhow::Result<T> {
    attempt.fold(
        Ok,
        |e| Err(e.into()),
        |e| Err(e.into()),
        |e| Err(e.into()),
        |e| Err(e.into()),
        |e| Err(e.into()),
    )
}
fn status<T>(attempt: LocalTxAttempt<T, PgError>) -> &'static str {
    attempt.fold(
        |_| "committed",
        |_| "not-started",
        |_| "rolled-back",
        |_| "rollback-failed",
        |_| "unknown",
        |_| "fenced",
    )
}
struct Fixture {
    runtime: Arc<PgRuntime>,
    store: Arc<PgStore>,
    outbox: Arc<PgOutboxStore<()>>,
    owner: PgPool,
    config: PgConfig,
}
async fn stores(
    config: PgConfig,
    clock: rss_device_command_postgres::CommandClock,
) -> anyhow::Result<(Arc<PgRuntime>, Arc<PgStore>, Arc<PgOutboxStore<()>>)> {
    stores_for(
        config,
        clock,
        CallerRoles::new(&["device_runtime"])?,
        BatchLimit::new(2)?,
    )
    .await
}
async fn stores_for(
    config: PgConfig,
    clock: rss_device_command_postgres::CommandClock,
    callers: CallerRoles,
    supersede_batch_size: BatchLimit,
) -> anyhow::Result<(Arc<PgRuntime>, Arc<PgStore>, Arc<PgOutboxStore<()>>)> {
    let runtime =
        Arc::new(PgRuntime::connect(config, Timer::new(), fence_fixture::storage()).await?);
    let outbox = Arc::new(PgOutboxStore::new(
        runtime.clone(),
        MessagingDomain::parse("device-tests")?,
        DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )?,
    )?);
    let selected = outbox.clone();
    let store = Arc::new(committed(
        runtime
            .local_tx(
                crate::execution(TenantId::parse(TENANT)?, 1),
                budget()?,
                move |tx| {
                    Box::pin(async move {
                        PgStore::new(
                            tx,
                            selected.writer().clone(),
                            clock,
                            &callers,
                            supersede_batch_size,
                        )
                        .await
                    })
                },
            )
            .await,
    )?);
    Ok((runtime, store, outbox))
}
async fn setup(fixture: &testkit::PgTlsFixture) -> anyhow::Result<Fixture> {
    setup_with_page_size(fixture, BatchLimit::new(2)?).await
}
async fn setup_with_page_size(
    fixture: &testkit::PgTlsFixture,
    limit: BatchLimit,
) -> anyhow::Result<Fixture> {
    let p = fixture.params();
    let owner = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(
            PgConnectOptions::new()
                .host(&p.host)
                .port(p.port)
                .database(&p.database)
                .username(&p.username)
                .options([
                    ("rss.tenant_id", "f47ac10b-58cc-4372-a567-0e02b2c3d479"),
                    ("rss.storage_target", "01010101010101010101010101010101"),
                    ("rss.storage_lineage", "02020202020202020202020202020202"),
                    ("rss.execution_epoch", "1"),
                ])
                .password(&p.password)
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert_from_pem(fixture.ca_pem().as_bytes().to_vec()),
        )
        .await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; CREATE ROLE device_owner NOLOGIN NOBYPASSRLS; CREATE ROLE device_runtime LOGIN PASSWORD 'fixture-only' NOBYPASSRLS; DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO device_owner',current_database()); END $$;").execute(&owner).await?;
    sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
        .execute(&owner)
        .await?;
    let mut install = owner.begin().await?;
    sqlx::raw_sql("SET LOCAL ROLE device_owner")
        .execute(&mut *install)
        .await?;
    sqlx::raw_sql(rss_device_command_postgres::MIGRATION_SQL)
        .execute(&mut *install)
        .await?;
    install.commit().await?;
    grant_runtime(&owner, "device_runtime").await?;
    let config = PgConfig::new(
        &p.host,
        p.port,
        &p.database,
        "device_runtime",
        PgPassword::new("fixture-only"),
        PgPrivateCa::from_pem(fixture.ca_pem().as_bytes().to_vec())?,
    );
    fence_fixture::provision(&owner).await?;
    let (runtime, store, outbox) = stores_for(
        config.clone(),
        rss_device_command_postgres::CommandClock::Postgres,
        CallerRoles::new(&["device_runtime"])?,
        limit,
    )
    .await?;
    Ok(Fixture {
        runtime,
        store,
        outbox,
        owner,
        config,
    })
}
// Test-owned provisioning, shared by single- and multi-login fixtures.
async fn grant_runtime(owner: &PgPool, role: &str) -> anyhow::Result<()> {
    let sql = "GRANT USAGE ON SCHEMA rss_transactional_messaging,rss_device_command TO device_runtime; GRANT SELECT ON rss_transactional_messaging.policy TO device_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON rss_transactional_messaging.inbox TO device_runtime; GRANT SELECT ON rss_transactional_messaging.outbox TO device_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.check_execution(),rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO device_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint),rss_transactional_messaging.next_outbox_wakeup(uuid,text),rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid),rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO device_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_device_command TO device_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_device_command TO device_runtime;";
    let quoted = format!("\"{}\"", role.replace('"', "\"\""));
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.replace("device_runtime", &quoted)))
        .execute(owner)
        .await?;
    Ok(())
}

impl Fixture {
    async fn controlled(
        &self,
    ) -> anyhow::Result<(Self, Arc<rss_device_command_postgres::IntegrationClock>)> {
        use rss_device_command_postgres::{CommandClock, IntegrationClock};
        let clock = Arc::new(IntegrationClock::new(10)?);
        let (runtime, store, outbox) =
            stores(self.config.clone(), CommandClock::Controlled(clock.clone())).await?;
        Ok((
            Self {
                runtime,
                store,
                outbox,
                owner: self.owner.clone(),
                config: self.config.clone(),
            },
            clock,
        ))
    }

    async fn initialize(&self, s: Scope, coordinate: Coordinate) -> anyhow::Result<()> {
        let store = self.store.clone();
        committed(
            self.runtime
                .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
                    Box::pin(async move { store.initialize(tx, s, coordinate).await })
                })
                .await,
        )
    }
    async fn queue(&self, name: &str, s: Scope, coordinate: Coordinate) -> anyhow::Result<Command> {
        let spec = spec(name, s, coordinate)?;
        let m = message(name, s.tenant())?;
        let store = self.store.clone();
        committed(
            self.runtime
                .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
                    Box::pin(async move { store.queue(tx, spec, Delivery::Outbox(m)).await })
                })
                .await,
        )
    }
    async fn load(&self, name: &str, s: Scope) -> anyhow::Result<Option<Command>> {
        let id = CommandId::parse(name)?;
        let store = self.store.clone();
        committed(
            self.runtime
                .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
                    Box::pin(async move { store.load(tx, s, &id).await })
                })
                .await,
        )
    }
    async fn report(
        &self,
        name: &str,
        s: Scope,
        coordinate: Coordinate,
        event: DeviceEvent,
    ) -> anyhow::Result<Transition> {
        let input = DeviceReport {
            source: ReportSource::Outbox,
            scope: s,
            command_id: CommandId::parse(name)?,
            coordinate,
            event,
        };
        let store = self.store.clone();
        committed(
            self.runtime
                .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
                    Box::pin(async move { store.report(tx, &input).await })
                })
                .await,
        )
    }
    async fn recover(&self, s: Scope) -> anyhow::Result<RecoveryPage> {
        let store = self.store.clone();
        let limit = BatchLimit::new(64)?;
        committed(
            self.runtime
                .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
                    Box::pin(async move { store.recover(tx, s, limit, None).await })
                })
                .await,
        )
    }
    async fn recover_exact(
        &self,
        names: &[&str],
        s: Scope,
    ) -> anyhow::Result<Vec<Option<Command>>> {
        let ids = names
            .iter()
            .map(|name| CommandId::parse(name))
            .collect::<Result<Vec<_>, _>>()?;
        let page = ExactCommandIds::new(&ids)?;
        let store = self.store.clone();
        committed(
            self.runtime
                .local_tx_with_context(
                    crate::execution(s.tenant(), 1),
                    budget()?,
                    page,
                    move |ids, tx| Box::pin(async move { store.recover_exact(tx, s, *ids).await }),
                )
                .await,
        )
    }
    async fn publish(&self) -> anyhow::Result<()> {
        // A claim returns one tenant's committed batch; drain all ready fixture batches.
        // One inherited deadline bounds the whole drain without retrying failed operations.
        let timer = Timer::new();
        let deadline = Deadline::from_timeout(&timer, Duration::from_secs(10))?;
        loop {
            let claims = self
                .outbox
                .claim_partition_heads(
                    crate::execution(crate::fixture_tenant(), 1),
                    std::num::NonZeroUsize::MIN.saturating_add(63),
                    OperationDeadline::from_cutoff(deadline, &timer),
                )
                .await?;
            if claims.is_empty() {
                return Ok(());
            }
            for claim in claims {
                self.outbox
                    .settle(
                        claim,
                        OutboxSettlement::Published(()),
                        OperationDeadline::from_cutoff(deadline, &timer),
                    )
                    .await?;
            }
        }
    }
    async fn count(&self, table: &str, id: &str) -> anyhow::Result<i64> {
        // Test-owned closed table selection; no caller SQL interpolation.
        let query = match table {
            "commands" => "SELECT count(*) FROM rss_device_command.commands WHERE command_id=$1",
            _ => "SELECT count(*) FROM rss_transactional_messaging.outbox WHERE message_id=$1",
        };
        Ok(sqlx::query_scalar(query)
            .bind(id)
            .fetch_one(&self.owner)
            .await?)
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_command_postgres_suite() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(180), async {
        let network = testkit::bridge_network("device-command").await?;
        let postgres = testkit::postgres_tls(
            testkit::NetworkAttachment {
                network: network.name(),
                dns_name: "device-command",
            },
            testkit::PgTlsServerIdentity::MatchingHost,
        )
        .await?;
        let mut fixture = setup(&postgres).await?;
        Box::pin(scenarios::direct::run(&fixture)).await?;
        scenarios::lifecycle(&fixture).await?;
        scenarios::authority_changes(&fixture).await?;
        scenarios::atomicity(&mut fixture).await?;
        scenarios::uncertainty(&mut fixture).await?;
        scenarios::isolation(&fixture).await?;
        scenarios::inbox(&fixture).await?;
        scenarios::bounds(&fixture).await?;
        scenarios::settlement_failures(&fixture).await?;
        scenarios::immutable_facts(&fixture).await?;
        scenarios::authority_rollback(&fixture).await?;
        scenarios::late_controls(&fixture).await?;
        Box::pin(scenarios::delayed_publication_read(&fixture)).await?;
        Box::pin(scenarios::exact::recovery(&fixture)).await?;
        Box::pin(scenarios::candidates::owner_pages(&fixture)).await?;
        scenarios::catalog_drift(&fixture).await?;
        scenarios::closed_catalog(&fixture).await?;
        scenarios::diagnostic_classes(&fixture).await?;
        scenarios::actual_state_redelivery(&fixture).await?;
        scenarios::permanent_inputs(&fixture).await?;
        crash::recovery(&fixture, &postgres).await?;
        scenarios::full_outbox_states(&fixture).await?;
        scenarios::authority_pages(&fixture).await?;
        Box::pin(scenarios::atomic_handoff(&fixture)).await?;
        scenarios::composition_boundaries(&fixture).await?;
        scenarios::compose_replay_after_advance(&mut fixture).await?;
        scenarios::controlled_time(&fixture).await?;
        fixture.runtime.close().await;
        fixture.owner.close().await;
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[allow(clippy::expect_used)] // reason: explicit fixture coordinates are validated before exercising the provider.
fn execution(
    tenant: rss_request_context::TenantId,
    epoch: i64,
) -> rss_transactional_messaging::fence::ExecutionBinding {
    use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
    ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).expect("fixture storage"),
        tenant,
        Epoch::new(epoch).expect("fixture epoch"),
    )
}

#[allow(clippy::expect_used)] // reason: independently selected fixture tenant, not envelope authority.
fn fixture_tenant() -> rss_request_context::TenantId {
    rss_request_context::TenantId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")
        .expect("fixture tenant")
}
