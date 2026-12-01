use rss_request_context::{Clock, Deadline, TenantId};
use rss_timeseries::*;
use rss_timeseries_postgres::{CursorKey, Fault, Limits, PgStore};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{
    num::{NonZeroU32, NonZeroU64},
    time::{Duration, Instant},
};
mod aggregation;
mod crash;
mod examples;
mod lifecycle;
mod queries;
mod security;
mod writing;
const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const OTHER: &str = "11111111-1111-4111-8111-111111111111";
struct Timer;
impl Clock for Timer {
    #[allow(clippy::disallowed_methods)] // reason: injected real fixture monotonic clock.
    fn now(&self) -> Instant {
        Instant::now()
    }
}
fn deadline() -> anyhow::Result<Deadline> {
    Ok(Deadline::from_timeout(&Timer, Duration::from_secs(15))?)
}
fn id(s: &str) -> anyhow::Result<Id> {
    Ok(Id::new(s)?)
}
fn limits() -> anyhow::Result<Limits> {
    Ok(Limits {
        max_prepare_waiters: 256,
        max_prepare_batches: NonZeroU32::new(4).ok_or(Error::InvalidInput)?,
        max_prepare_bytes: NonZeroU32::new(Limits::MIN_PREPARE_BYTES).ok_or(Error::InvalidInput)?,
        max_points: NonZeroU32::new(100).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_series: NonZeroU32::new(20).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_bytes: NonZeroU32::new(1024 * 1024).ok_or_else(|| anyhow::anyhow!("positive"))?,
        replay_micros: NonZeroU64::new(60_000_000).ok_or_else(|| anyhow::anyhow!("positive"))?,
        cursor_micros: NonZeroU64::new(60_000_000).ok_or_else(|| anyhow::anyhow!("positive"))?,
    })
}
struct Product(TenantId);
impl Authority for Product {
    fn authorize(&self, a: Access<'_>) -> Result<(), Error> {
        let tenant = match a {
            Access::Write(v) => v.stream().scope().tenant(),
            Access::Receipt(v) => v.stream.scope().tenant(),
            Access::Query(v) => v.selection().scope().tenant(),
            Access::Aggregate(v) => v.spec().stream().scope().tenant(),
            Access::Maintain(v) => v.scope().tenant(),
            Access::DefinitionRead(v) => v.scope.tenant(),
            Access::Definition(DefinitionMutation::Register { definition, .. }) => {
                definition.spec().scope.tenant()
            }
            Access::Definition(DefinitionMutation::Retire { id, .. }) => id.scope.tenant(),
        };
        if tenant == self.0 {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}
fn authority(tenant: &str) -> anyhow::Result<Product> {
    Ok(Product(TenantId::parse(tenant)?))
}
fn definition(tenant: &str) -> anyhow::Result<Definition> {
    Ok(Definition::new(DefinitionSpec {
        scope: Scope::new(TenantId::parse(tenant)?, id("metrics")?),
        key: id("temperature")?,
        version: 1,
        unit: id("units")?,
        metric: Metric::Gauge {
            number: NumberKind::U64,
        },
        dimensions: DimensionRules {
            allowed: Default::default(),
            required: Default::default(),
            max_count: 0,
            max_value_bytes: 256,
            max_total_bytes: 32768,
        },
    })?)
}
fn sample(d: &Definition, name: &str, time: i64, value: u64) -> anyhow::Result<Sample> {
    Ok(Sample::new(SampleInput {
        stream: Stream::new(d.spec().scope.clone(), id("sensor")?, id("generation")?),
        series: Series::new(
            d.clone(),
            id("device")?,
            id("resource")?,
            Default::default(),
        )?,
        id: id(name)?,
        sequence: value,
        observed_at: Timestamp::new(time)?,
        interval: None,
        reading: Reading::Valid(Value::Number(Number::U64(value))),
    })?)
}
fn batch(name: &str, samples: Vec<Sample>) -> anyhow::Result<Batch> {
    let stream = samples
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty"))?
        .input()
        .stream
        .clone();
    Ok(Batch::new(stream, id(name)?, samples)?)
}
fn query(d: &Definition, mode: QueryMode, points: u32) -> anyhow::Result<Query> {
    Ok(Query::new(
        Selection::Resource {
            scope: d.spec().scope.clone(),
            subject: id("device")?,
            resource: id("resource")?,
            keys: Default::default(),
        },
        Interval::new(Timestamp::new(0)?, Timestamp::new(i64::MAX)?)?,
        QueryBudget {
            max_points: NonZeroU32::new(points).ok_or_else(|| anyhow::anyhow!("positive"))?,
            max_series: NonZeroU32::new(10).ok_or_else(|| anyhow::anyhow!("positive"))?,
        },
        mode,
    )?)
}
fn receipt_query(b: &Batch) -> anyhow::Result<ReceiptQuery> {
    Ok(ReceiptQuery {
        stream: b.stream().clone(),
        batch_id: b.id().clone(),
        digest: b.digest()?,
    })
}
fn confirmed<T>(v: Outcome<T>) -> anyhow::Result<T> {
    match v {
        Outcome::Accepted(v) | Outcome::Replay(v) => Ok(v),
        Outcome::Unknown => anyhow::bail!("unexpected unknown"),
    }
}
const ROLES: &str = "CREATE ROLE ts_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE ts_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE ts_migrator LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; GRANT ts_owner TO ts_migrator; GRANT CREATE ON DATABASE rss_test TO ts_owner;";
const GRANTS: &str = "GRANT USAGE ON SCHEMA rss_timeseries TO ts_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_timeseries TO ts_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_timeseries TO ts_runtime; REVOKE EXECUTE ON FUNCTION rss_timeseries.create_partition(bigint,bigint) FROM ts_runtime;";
struct Fixture {
    profile: rss_timeseries_postgres::StorageProfile,
    maintenance: Option<PgPool>,
    admin: PgPool,
    pool: PgPool,
    store: PgStore<Timer>,
    pg: testkit::PgTlsFixture,
    _network: testkit::BridgeNetwork,
}
impl Fixture {
    async fn new(name: &str) -> anyhow::Result<Self> {
        Self::on_profile(name, rss_timeseries_postgres::StorageProfile::PostgreSQL).await
    }
    async fn on_profile(
        name: &str,
        profile: rss_timeseries_postgres::StorageProfile,
    ) -> anyhow::Result<Self> {
        Self::with_limits(name, profile, limits()?).await
    }
    async fn with_limits(
        name: &str,
        profile: rss_timeseries_postgres::StorageProfile,
        limits: Limits,
    ) -> anyhow::Result<Self> {
        let network = testkit::bridge_network(name).await?;
        let attachment = testkit::NetworkAttachment {
            network: network.name(),
            dns_name: name,
        };
        let pg = if matches!(profile, rss_timeseries_postgres::StorageProfile::PostgreSQL) {
            testkit::postgres_tls(attachment, testkit::PgTlsServerIdentity::MatchingHost).await?
        } else {
            testkit::timescaledb_tls(attachment, testkit::PgTlsServerIdentity::MatchingHost).await?
        };
        let p = pg.params();
        let base = PgConnectOptions::new()
            .host(&p.host)
            .port(p.port)
            .database(&p.database)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec());
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(base.clone().username(&p.username).password(&p.password))
            .await?;
        install_schema(&admin, &profile).await?;
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(base.clone().username("ts_runtime").password("fixture-only"))
            .await?;
        let maintenance = if matches!(
            profile,
            rss_timeseries_postgres::StorageProfile::TimescaleDedicatedTenant(_)
        ) {
            Some(
                PgPoolOptions::new()
                    .max_connections(2)
                    .after_connect(|c, _| {
                        Box::pin(async move {
                            sqlx::query("SET ROLE ts_owner").execute(c).await?;
                            Ok(())
                        })
                    })
                    .connect_with(base.username("ts_migrator").password("fixture-only"))
                    .await?,
            )
        } else {
            None
        };
        let catalog: String = sqlx::query_scalar(include_str!(
            "../../../crates/timeseries-postgres/src/catalog.sql"
        ))
        .fetch_one(&pool)
        .await?;
        let store = PgStore::new(
            profile.clone(),
            match &maintenance {
                Some(owner) => rss_timeseries_postgres::StoreConnections::Native {
                    runtime: pool.clone(),
                    maintenance: owner.clone(),
                },
                None => rss_timeseries_postgres::StoreConnections::Runtime(pool.clone()),
            },
            Timer,
            limits,
            CursorKey::new([17; 32]),
            deadline()?,
        )
        .await
        .map_err(|e| anyhow::anyhow!("store admission: {e:?}; catalog={catalog}"))?;
        Ok(Self {
            profile,
            maintenance,
            admin,
            pool,
            store,
            pg,
            _network: network,
        })
    }
    async fn register(&self, d: &Definition) -> anyhow::Result<()> {
        confirmed(
            self.store
                .change(
                    &Authorized::<DefinitionMutation>::verify(
                        &authority(&d.spec().scope.tenant().to_string())?,
                        DefinitionMutation::Register {
                            definition: d.clone(),
                            expected_latest: None,
                        },
                    )?,
                    deadline()?,
                )
                .await?,
        )?;
        Ok(())
    }
    async fn write(&self, b: &Batch) -> Result<Outcome<Receipt>, Error> {
        let auth = Product(b.stream().scope().tenant());
        self.store
            .write(
                &Authorized::<Batch>::verify(&auth, b.clone())?,
                Deadline::from_timeout(&Timer, Duration::from_secs(15))
                    .map_err(|_| Error::InvalidInput)?,
            )
            .await
    }
    async fn check_original_replay(&self, b: &Batch) -> anyhow::Result<()> {
        let q = Authorized::<ReceiptQuery>::verify(
            &authority(&b.stream().scope().tenant().to_string())?,
            receipt_query(b)?,
        )?;
        let Lookup::Found(stored) = self.store.receipt(&q, deadline()?).await? else {
            anyhow::bail!("original receipt missing");
        };
        let Outcome::Replay(replay) = self.write(b).await? else {
            anyhow::bail!("original batch did not replay");
        };
        for receipt in [&stored, &replay] {
            assert_eq!(receipt.identity().stream, *b.stream());
            assert_eq!(receipt.identity().batch_id, *b.id());
            assert_eq!(receipt.identity().digest, b.digest()?);
            assert_eq!(
                (receipt.new_samples() as usize, receipt.replayed_samples()),
                (b.samples().len(), 0)
            );
        }
        assert_eq!(replay.received_at(), stored.received_at());
        assert_eq!(replay.replay_until(), stored.replay_until());
        Ok(())
    }
    async fn occupy_runtime_pool(
        &self,
    ) -> anyhow::Result<Vec<sqlx::pool::PoolConnection<sqlx::Postgres>>> {
        let mut occupied = Vec::new();
        for _ in 0..self.pool.options().get_max_connections() {
            occupied.push(self.pool.acquire().await?);
        }
        Ok(occupied)
    }
    async fn count(&self) -> anyhow::Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.samples")
                .fetch_one(&self.admin)
                .await?,
        )
    }
}

async fn install_schema(
    admin: &PgPool,
    profile: &rss_timeseries_postgres::StorageProfile,
) -> anyhow::Result<()> {
    sqlx::raw_sql(ROLES).execute(admin).await?;
    if !matches!(profile, rss_timeseries_postgres::StorageProfile::PostgreSQL) {
        sqlx::query("CREATE EXTENSION IF NOT EXISTS timescaledb")
            .execute(admin)
            .await?;
    }
    let mut c = admin.acquire().await?;
    sqlx::raw_sql("SET ROLE ts_owner").execute(&mut *c).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(profile.installation_sql()?.as_str()))
        .execute(&mut *c)
        .await?;
    provision_profile(&mut c, profile).await?;
    drop(c);
    Ok(())
}

mod timescale;

async fn provision_profile(
    connection: &mut sqlx::PgConnection,
    profile: &rss_timeseries_postgres::StorageProfile,
) -> anyhow::Result<()> {
    if matches!(profile, rss_timeseries_postgres::StorageProfile::PostgreSQL) {
        sqlx::raw_sql("SELECT rss_timeseries.create_partition(0,100); SELECT rss_timeseries.create_partition(100,9223372036854775807); RESET ROLE;").execute(&mut *connection).await?;
        sqlx::raw_sql(GRANTS).execute(&mut *connection).await?;
    } else {
        sqlx::raw_sql("RESET ROLE; GRANT USAGE ON SCHEMA rss_timeseries TO ts_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_timeseries TO ts_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_timeseries TO ts_runtime; REVOKE EXECUTE ON FUNCTION rss_timeseries.integer_now() FROM ts_runtime;").execute(&mut *connection).await?;
        if matches!(
            profile,
            rss_timeseries_postgres::StorageProfile::TimescaleDedicatedTenant(_)
        ) {
            sqlx::raw_sql(
                "REVOKE EXECUTE ON FUNCTION rss_timeseries.project_gauge() FROM ts_runtime;",
            )
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}
