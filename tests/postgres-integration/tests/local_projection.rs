/* rss-ci
[[risk_group]]
id = "pg.projection.consumer"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "consumer"
inputs = ["src/grants-consumer.sql"]

[[risk_group]]
id = "pg.outbox.partition-head"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "partition_head"
role = "scale"
inputs = ["src/grants-consumer.sql"]
test_inputs = ["tests/local_projection/scale.rs", "tests/local_projection/claim_progress.rs", "tests/messaging/plan_rows.rs"]
scale_inputs = ["src/outbox.rs", "src/outbox/", "src/outbox_admission.rs", "src/outbox_storage_probe.sql", "src/projection.rs", "src/transaction.rs", "migrations/install.sql"]
scale_excludes = ["src/archive/", "src/dr.rs", "src/recovery/"]
workspace_inputs = ["crates/testkit/src/containers/postgres.rs", "crates/transactional-messaging/src/outbox.rs", "crates/transactional-messaging-runtime/src/relay.rs", "crates/transactional-messaging-runtime/src/relay/", "tests/fixtures/message_fence.rs", "tests/fixtures/message_recovery.rs"]
*/
use anyhow::Context;
#[path = "local_projection/claim_progress.rs"]
mod claim_progress;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
#[path = "messaging/plan_rows.rs"]
mod plan_rows;
#[path = "../../../crates/examples/probes/local-projection.rs"]
mod probe;
#[path = "local_projection/scale.rs"]
mod scale;
use plan_rows::examined;
#[path = "../../fixtures/message_recovery.rs"]
mod support;
use rss_transactional_messaging::{
    message::*,
    outbox::{OutboxWriter, PendingMessage},
    policy::{DeliveryBudget, OperationDeadline},
    transaction::LocalTxAttempt,
};
use rss_transactional_messaging_postgres::*;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use support::{Timer, tenant};
fn deadline() -> OperationDeadline {
    let timer = Timer::new();
    OperationDeadline::from_cutoff(timer.cutoff(), &timer)
}
fn domain() -> anyhow::Result<MessagingDomain> {
    Ok(MessagingDomain::parse("orders")?)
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
fn message(id: &str, domain: &str) -> anyhow::Result<MessageEnvelope<Vec<u8>>> {
    message_partition(id, domain, None)
}
fn message_partition(
    id: &str,
    domain: &str,
    partition: Option<PartitionKey>,
) -> anyhow::Result<MessageEnvelope<Vec<u8>>> {
    let original = support::message(id);
    let authored = AuthoredMessageMetadata::new(
        tenant(),
        original.metadata().occurred_at(),
        MessagingDomain::parse(domain)?,
        original.metadata().route().clone(),
        original.metadata().contract().clone(),
    );
    Ok(MessageEnvelope::new(
        MessageId::parse(id)?,
        MessageMetadata::new(
            authored,
            MessageMetadataExtensions::new(None, partition, None, Default::default()),
        ),
        b"frozen-source".to_vec(),
    ))
}
struct Fixture {
    owner: PgPool,
    raw_worker: PgPool,
    producer: Arc<PgRuntime>,
    worker: Arc<PgRuntime>,
}
impl Fixture {
    async fn append(&self, id: &str, domain: &str) -> anyhow::Result<()> {
        Self::append_on(&self.producer, id, domain).await
    }
    async fn append_on(runtime: &Arc<PgRuntime>, id: &str, domain: &str) -> anyhow::Result<()> {
        let writer = PgOutboxWriter::new(runtime.clone(), MessagingDomain::parse(domain)?);
        let message = PendingMessage::new(message(id, domain)?);
        committed(
            runtime
                .local_tx_with_context(
                    crate::execution(tenant(), 1),
                    deadline(),
                    (writer, Some(message)),
                    |(writer, message), tx| {
                        Box::pin(async move {
                            let message = message.take().ok_or_else(|| {
                                sqlx::Error::Protocol("fixture callback repeated".into())
                            })?;
                            writer
                                .append(tx, message)
                                .await
                                .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
                            Ok(())
                        })
                    },
                )
                .await,
        )
    }
}
async fn install(
    pg: &testkit::PgTlsFixture,
    owner: &PgPool,
    candidate: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(binary) = candidate {
        let mut input =
            testkit::example_process::pg_input(pg, &pg.params().username, &tenant().to_string());
        input["install"] = true.into();
        input["password"] = pg.params().password.clone().into();
        testkit::example_process::run_binary(binary, &input, Duration::from_secs(60)).await?;
    } else {
        sqlx::raw_sql(MIGRATION_SQL).execute(owner).await?;
        let mut tx = owner.begin().await?;
        grant_consumer(&mut tx, "projection_worker").await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn prepare_projection(
    candidate: Option<&str>,
) -> anyhow::Result<(testkit::BridgeNetwork, testkit::PgTlsFixture, Fixture)> {
    let network = testkit::bridge_network("local-projection").await?;
    let pg = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "local-projection",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let params = pg.params();
    let options = PgConnectOptions::new()
        .host(&params.host)
        .port(params.port)
        .database(&params.database)
        .options([
            ("rss.tenant_id", "11111111-1111-1111-1111-111111111111"),
            ("rss.storage_target", "01010101010101010101010101010101"),
            ("rss.storage_lineage", "02020202020202020202020202020202"),
            ("rss.execution_epoch", "1"),
        ])
        .username(&params.username)
        .password(&params.password)
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec());
    let owner = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(options.clone())
        .await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; CREATE ROLE projection_producer LOGIN PASSWORD 'fixture-only' NOBYPASSRLS; CREATE ROLE projection_worker LOGIN PASSWORD 'fixture-only' NOBYPASSRLS;").execute(&owner).await?;
    install(&pg, &owner, candidate).await?;
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO projection_producer; GRANT SELECT ON rss_transactional_messaging.policy,rss_transactional_messaging.outbox TO projection_producer; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO projection_producer;").execute(&owner).await?;
    fence_fixture::provision(&owner).await?;
    let config = |user| -> anyhow::Result<PgConfig> {
        Ok(PgConfig::new(
            &params.host,
            params.port,
            &params.database,
            user,
            PgPassword::new("fixture-only"),
            PgPrivateCa::from_pem(pg.ca_pem().as_bytes().to_vec())?,
        ))
    };
    let producer = Arc::new(
        PgRuntime::connect(
            config("projection_producer")?,
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    let worker = Arc::new(
        PgRuntime::connect(
            config("projection_worker")?,
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    let raw_worker = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(
            options
                .username("projection_worker")
                .password("fixture-only"),
        )
        .await?;
    let fixture = Fixture {
        owner,
        raw_worker,
        producer,
        worker,
    };
    Ok((network, pg, fixture))
}

async fn run(
    candidate: Option<&str>,
    scenario: impl AsyncFnOnce(&Fixture, &testkit::PgTlsFixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let (_network, pg, f) =
        tokio::time::timeout(Duration::from_secs(300), prepare_projection(candidate))
            .await
            .context("projection fixture preparation timed out")??;
    let result = scenario(&f, &pg).await;
    if tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            f.worker.close(),
            f.producer.close(),
            f.raw_worker.close(),
            f.owner.close()
        );
    })
    .await
    .is_err()
    {
        result.context("projection fixture cleanup also timed out")?;
        anyhow::bail!("projection fixture cleanup timed out");
    }
    result
}

mod consumer {
    use super::*;

    #[tokio::test]
    async fn projection_consumer() -> anyhow::Result<()> {
        let candidate = match std::env::var("RSS_LOCAL_PROJECTION_EXAMPLE") {
            Ok(binary) => Some(binary),
            Err(std::env::VarError::NotPresent) => None,
            Err(e) => return Err(e.into()),
        };
        let candidate = candidate.as_deref();
        run(candidate, async |f, pg| {
            tokio::time::timeout(
                Duration::from_secs(180),
                consume_projection(f, pg, candidate),
            )
            .await
            .context("projection consumer behavior timed out")?
        })
        .await
    }
}

async fn consume_projection(
    f: &Fixture,
    pg: &testkit::PgTlsFixture,
    candidate: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::raw_sql("CREATE TABLE public.effect_a(id text PRIMARY KEY); GRANT INSERT ON public.effect_a TO projection_worker").execute(&f.owner).await?;
    for (id, domain) in [
        ("candidate-success", "orders"),
        ("candidate-unknown", "billing"),
    ] {
        f.append(id, domain).await?;
    }
    let input = testkit::example_process::pg_input(pg, "projection_worker", &tenant().to_string());
    if let Some(binary) = candidate {
        testkit::example_process::run_binary(binary, &input, Duration::from_secs(60)).await?;
    } else {
        probe::run(serde_json::from_value(input)?, false).await?;
    }
    for (id, domain, group) in [
        ("candidate-success", "orders", "projection"),
        ("candidate-unknown", "billing", "billing-projection"),
    ] {
        receipt_matches(f, id, domain, group).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.effect_a WHERE id=$1")
            .bind(id)
            .fetch_one(&f.owner)
            .await?;
        assert_eq!(count, 1);
    }
    if let Some(binary) = candidate {
        eprintln!("external-provider-consumer PASS {binary}");
    }
    Ok(())
}
async fn receipt_matches(f: &Fixture, id: &str, domain: &str, group: &str) -> anyhow::Result<()> {
    let matched: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id) WHERE o.tenant_id=$1::uuid AND o.message_id=$2 AND o.domain=$3 AND i.consumer_group=$4 AND o.projected_group=i.consumer_group AND o.fingerprint=i.fingerprint AND o.status='published' AND i.disposition='succeeded'")
        .bind(tenant().to_string()).bind(id).bind(domain).bind(group).fetch_one(&f.owner).await?;
    assert_eq!(matched, 1);
    Ok(())
}
mod partition_head {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn outbox_partition_head_scale() -> anyhow::Result<()> {
        scale_experiment(scale::full_drain).await
    }
    #[tokio::test]
    async fn outbox_partition_head_scale_profile() -> anyhow::Result<()> {
        scale_experiment(scale::profile_populations).await
    }

    #[tokio::test]
    async fn outbox_partition_head_scale_sparse_due() -> anyhow::Result<()> {
        scale_experiment(scale::sparse_due).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn outbox_partition_head_scale_long_prefix() -> anyhow::Result<()> {
        scale_experiment(async |f| claim_progress::run(f, 10_000).await).await
    }
}

async fn scale_experiment(
    scenario: impl AsyncFnOnce(&Fixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(1200),
        Box::pin(run(None, async |fixture, _pg| scenario(fixture).await)),
    )
    .await?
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
    tenant()
}
