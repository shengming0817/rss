use deployment::{OTHER, TENANT};
use rss_request_context::{Clock, Deadline, TenantId};
use rss_timeseries::*;
use rss_timeseries_clickhouse::{
    ChOwner, ChStore, ConnectionConfig, Credentials, CursorKey, Limits,
};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{
    num::{NonZeroU32, NonZeroU64},
    time::{Duration, Instant},
};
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
        max_in_flight: NonZeroU32::new(16).ok_or(Error::InvalidInput)?,
        max_waiters: 16,
        max_fences: NonZeroU32::new(100).ok_or_else(|| anyhow::anyhow!("positive"))?,
        operation_permits: NonZeroU32::new(16).ok_or(Error::InvalidInput)?,
        query_threads: NonZeroU32::MIN,
        max_points: NonZeroU32::new(100).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_series: NonZeroU32::new(20).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_bytes: NonZeroU32::new(1024 * 1024).ok_or_else(|| anyhow::anyhow!("positive"))?,
        replay_micros: NonZeroU64::new(60_000_000).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_scan_rows: NonZeroU64::new(100000).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_scan_bytes: NonZeroU64::new(16777216).ok_or_else(|| anyhow::anyhow!("positive"))?,
        max_memory_bytes: NonZeroU64::new(67108864).ok_or_else(|| anyhow::anyhow!("positive"))?,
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
fn stream_batch(d: &Definition, source: &str, name: &str, time: i64) -> anyhow::Result<Batch> {
    let mut input = sample(d, name, time, 1)?.input().clone();
    input.stream = Stream::new(d.spec().scope.clone(), id(source)?, id("generation")?);
    batch(name, vec![Sample::new(input)?])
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

// Test assembly retains the explicit resource owner; production has no owning Store facade.
struct OwnedStore {
    access: ChStore<Timer>,
    owner: ChOwner<Timer>,
}
impl std::ops::Deref for OwnedStore {
    type Target = ChStore<Timer>;
    fn deref(&self) -> &Self::Target {
        &self.access
    }
}
fn credentials(user: &str) -> Result<Credentials, Error> {
    Credentials::new(user.into(), "fixture-only".into())
}
async fn bind(
    owner: &ChOwner<Timer>,
    tenant: &str,
    reader: &str,
) -> anyhow::Result<ChStore<Timer>> {
    Ok(owner
        .bind_tenant(
            TenantId::parse(tenant)?,
            credentials(reader)?,
            CursorKey::new([42; 32]),
            NonZeroU64::new(1).ok_or(Error::InvalidInput)?,
            deadline()?,
        )
        .await?)
}
struct Fixture<'a> {
    admin: PgPool,
    pool: PgPool,
    store: OwnedStore,
    ch: &'a testkit::ClickHouseFixture,
    pg: &'a testkit::PgTlsFixture,
}
async fn prove(
    name: &str,
    scenario: impl AsyncFnOnce(Fixture<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    deployment::run(name, async |db, admin| {
        let p = db.pg.params();
        let options = PgConnectOptions::new()
            .host(&p.host)
            .port(p.port)
            .database(&p.database)
            .username("ch_runtime")
            .password("fixture-only")
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(db.pg.ca_pem().as_bytes().to_vec());
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        let store = open(db.ch.endpoint(), db.ch.ca_pem(), pool.clone(), limits()?).await?;
        let result = scenario(Fixture {
            admin: admin.clone(),
            pool: pool.clone(),
            store,
            ch: db.ch,
            pg: db.pg,
        })
        .await;
        pool.close().await;
        result
    })
    .await
}
async fn open(endpoint: &str, ca: &str, pool: PgPool, caps: Limits) -> anyhow::Result<OwnedStore> {
    let config = ConnectionConfig::new(
        endpoint,
        ca.as_bytes(),
        credentials("ch_writer")?,
        credentials("ch_maint")?,
    )?;
    let owner = ChOwner::new(pool, config, Timer, caps, deadline()?).await?;
    let access = bind(&owner, TENANT, "ch_reader").await?;
    Ok(OwnedStore { owner, access })
}
impl Fixture<'_> {
    async fn pool(&self, max: u32) -> anyhow::Result<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(max)
            .connect_with((*self.pool.connect_options()).clone())
            .await?)
    }
    async fn reopen(&self) -> anyhow::Result<OwnedStore> {
        open(
            self.ch.endpoint(),
            self.ch.ca_pem(),
            self.pool(4).await?,
            limits()?,
        )
        .await
    }
    async fn register(&self, d: &Definition) -> anyhow::Result<()> {
        register(&self.store, d).await
    }
    async fn write(&self, b: &Batch) -> anyhow::Result<Outcome<Receipt>> {
        write(&self.store, b.clone()).await
    }
    async fn read(&self, d: &Definition) -> anyhow::Result<Page> {
        Ok(self
            .store
            .query(&read_request(d, 100)?, None, deadline()?)
            .await?)
    }
    async fn maintain(
        &self,
        name: &str,
        action: MaintenanceAction,
    ) -> anyhow::Result<MaintenanceProgress> {
        self.maintain_rows(name, action, 2).await
    }

    async fn maintain_rows(
        &self,
        name: &str,
        action: MaintenanceAction,
        rows: u32,
    ) -> anyhow::Result<MaintenanceProgress> {
        let r = Authorized::<MaintenanceRequest>::verify(
            &authority(TENANT)?,
            MaintenanceRequest::new(
                id(name)?,
                action,
                MaintenanceBudget {
                    rows: NonZeroU32::new(rows).ok_or(Error::InvalidInput)?,
                    buckets: NonZeroU32::new(1).ok_or(Error::InvalidInput)?,
                },
            )?,
        )?;
        let mut next = None;
        for _ in 0..60 {
            match confirmed(self.store.step(&r, next.as_ref(), deadline()?).await?)? {
                MaintenanceProgress::More { next: n, .. } => next = Some(n),
                v => return Ok(v),
            }
        }
        anyhow::bail!("bounded maintenance did not finish")
    }
}
async fn register(store: &ChStore<Timer>, d: &Definition) -> anyhow::Result<()> {
    confirmed(
        store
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
async fn write(store: &ChStore<Timer>, b: Batch) -> anyhow::Result<Outcome<Receipt>> {
    Ok(store
        .write(
            &Authorized::<Batch>::verify(&authority(&b.stream().scope().tenant().to_string())?, b)?,
            deadline()?,
        )
        .await?)
}
fn read_request(d: &Definition, points: u32) -> anyhow::Result<Authorized<Query>> {
    Ok(Authorized::<Query>::verify(
        &authority(&d.spec().scope.tenant().to_string())?,
        query(d, QueryMode::History, points)?,
    )?)
}

fn window(start: i64, end: i64) -> anyhow::Result<Interval> {
    Ok(Interval::new(Timestamp::new(start)?, Timestamp::new(end)?)?)
}
fn count_query(b: &Batch, end: i64, points: u32) -> anyhow::Result<Authorized<AggregateQuery>> {
    let spec = SummarySpec::new(
        b.stream().clone(),
        b.samples()[0].input().series.clone(),
        NonZeroU64::new(100).ok_or(Error::Invariant)?,
        CoveragePolicy::ObservedOnly,
        None,
    )?;
    authorized(spec, window(0, end)?, points, AggregateOp::Count)
}
fn authorized(
    spec: SummarySpec,
    range: Interval,
    points: u32,
    op: AggregateOp,
) -> anyhow::Result<Authorized<AggregateQuery>> {
    Ok(Authorized::<AggregateQuery>::verify(
        &authority(TENANT)?,
        AggregateQuery::new(
            spec,
            range,
            QueryBudget {
                max_points: NonZeroU32::new(points).ok_or(Error::Invariant)?,
                max_series: NonZeroU32::MIN,
            },
            op,
        )?,
    )?)
}
async fn recompute(
    f: &Fixture<'_>,
    name: &str,
    q: &Authorized<AggregateQuery>,
) -> anyhow::Result<()> {
    assert!(matches!(
        f.maintain(
            name,
            MaintenanceAction::Recompute {
                spec: q.request().spec().clone(),
                window: q.request().query().window(),
            }
        )
        .await?,
        MaintenanceProgress::Complete { .. }
    ));
    Ok(())
}
async fn first_cursor(
    f: &Fixture<'_>,
    q: &Authorized<AggregateQuery>,
) -> anyhow::Result<Continuation> {
    Ok(f.store
        .aggregate(q, None, deadline()?)
        .await?
        .next
        .ok_or(Error::Invariant)?)
}
fn authorized_receipt(b: &Batch) -> anyhow::Result<Authorized<ReceiptQuery>> {
    Ok(Authorized::<ReceiptQuery>::verify(
        &authority(TENANT)?,
        receipt_query(b)?,
    )?)
}
fn same_receipt(a: &Receipt, b: &Receipt) {
    assert_eq!(a.identity().digest, b.identity().digest);
    assert_eq!(a.identity().batch_id, b.identity().batch_id);
    assert_eq!(a.identity().stream, b.identity().stream);
    assert_eq!(
        (
            a.received_at(),
            a.replay_until(),
            a.new_samples(),
            a.replayed_samples()
        ),
        (
            b.received_at(),
            b.replay_until(),
            b.new_samples(),
            b.replayed_samples()
        )
    );
}
