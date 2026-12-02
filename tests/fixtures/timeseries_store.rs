pub(crate) use rss_request_context::{Deadline, TenantId};
pub(crate) use rss_timeseries::*;
pub(crate) use rss_timeseries_postgres::{
    CursorKey, Limits, PgStore, StorageProfile, StoreConnections,
};
pub(crate) use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
pub(crate) use std::{
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};
#[path = "pg_clock.rs"]
mod clock;
pub(crate) use clock::TestClock as Timer;
#[path = "timeseries_roles.rs"]
mod roles;
pub(crate) use roles::{GRANTS, ROLES, TENANT};
pub(crate) const OTHER: &str = "11111111-1111-4111-8111-111111111111";
pub(crate) fn deadline() -> anyhow::Result<Deadline> {
    Ok(Deadline::from_timeout(&Timer, Duration::from_secs(15))?)
}
pub(crate) fn id(s: &str) -> anyhow::Result<Id> {
    Ok(Id::new(s)?)
}
pub(crate) fn limits() -> anyhow::Result<Limits> {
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
pub(crate) struct Product(pub(crate) TenantId);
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
pub(crate) fn authority(tenant: &str) -> anyhow::Result<Product> {
    Ok(Product(TenantId::parse(tenant)?))
}
pub(crate) fn definition(tenant: &str) -> anyhow::Result<Definition> {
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
pub(crate) fn sample(d: &Definition, name: &str, time: i64, value: u64) -> anyhow::Result<Sample> {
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
pub(crate) fn batch(name: &str, samples: Vec<Sample>) -> anyhow::Result<Batch> {
    let stream = samples
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty"))?
        .input()
        .stream
        .clone();
    Ok(Batch::new(stream, id(name)?, samples)?)
}
pub(crate) fn query(d: &Definition, mode: QueryMode, points: u32) -> anyhow::Result<Query> {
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
pub(crate) fn receipt_query(b: &Batch) -> anyhow::Result<ReceiptQuery> {
    Ok(ReceiptQuery {
        stream: b.stream().clone(),
        batch_id: b.id().clone(),
        digest: b.digest()?,
    })
}
pub(crate) fn confirmed<T>(v: Outcome<T>) -> anyhow::Result<T> {
    match v {
        Outcome::Accepted(v) | Outcome::Replay(v) => Ok(v),
        Outcome::Unknown => anyhow::bail!("unexpected unknown"),
    }
}
pub(crate) struct Fixture {
    pub admin: PgPool,
    pub pool: PgPool,
    pub store: PgStore<Timer>,
    pub profile: StorageProfile,
    caps: Limits,
    pub maintenance: Option<PgPool>,
    _pg: testkit::PgTlsFixture,
    _network: testkit::BridgeNetwork,
}
impl Fixture {
    pub async fn open(name: &str, profile: StorageProfile, caps: Limits) -> anyhow::Result<Self> {
        Self::with_connections(name, profile, caps, 1).await
    }
    pub async fn with_connections(
        name: &str,
        profile: StorageProfile,
        caps: Limits,
        connections: u32,
    ) -> anyhow::Result<Self> {
        let network = testkit::bridge_network(name).await?;
        let attachment = testkit::NetworkAttachment {
            network: network.name(),
            dns_name: name,
        };
        let pg = crate::database(attachment).await?;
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
        sqlx::raw_sql(ROLES).execute(&admin).await?;
        let maintenance = crate::install(&admin, &profile, &base).await?;
        let pool = PgPoolOptions::new()
            .max_connections(connections)
            .connect_with(
                base.username("ts_runtime")
                    .password("fixture-only")
                    .application_name(name),
            )
            .await?;
        let store = PgStore::new(
            profile.clone(),
            crate::connections(&pool, maintenance.as_ref()),
            Timer,
            caps.clone(),
            CursorKey::new([17; 32]),
            deadline()?,
        )
        .await?;
        Ok(Self {
            profile,
            caps,
            admin,
            pool,
            maintenance,
            store,
            _pg: pg,
            _network: network,
        })
    }
    pub async fn reopen(&self) -> Result<PgStore<Timer>, Error> {
        self.reopen_with_limits(self.caps.clone()).await
    }
    pub async fn reopen_with_limits(&self, caps: Limits) -> Result<PgStore<Timer>, Error> {
        PgStore::new(
            self.profile.clone(),
            crate::connections(&self.pool, self.maintenance.as_ref()),
            Timer,
            caps,
            CursorKey::new([17; 32]),
            deadline().map_err(|_| Error::InvalidInput)?,
        )
        .await
    }
    pub async fn register(&self, d: &Definition) -> anyhow::Result<()> {
        confirmed(
            self.store
                .change(
                    &Authorized::<DefinitionMutation>::verify(
                        &Product(d.spec().scope.tenant()),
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
    pub async fn write(&self, b: &Batch) -> Result<Outcome<Receipt>, Error> {
        self.store
            .write(
                &Authorized::<Batch>::verify(&Product(b.stream().scope().tenant()), b.clone())?,
                Deadline::from_timeout(&Timer, Duration::from_secs(15))
                    .map_err(|_| Error::InvalidInput)?,
            )
            .await
    }
    pub async fn parent_tenants(&self, tenant: &str) -> anyhow::Result<Vec<String>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
        let visible = sqlx::query_scalar("SELECT tenant_id::text FROM rss_timeseries.samples")
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(visible)
    }
    pub async fn count(&self) -> anyhow::Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.samples")
                .fetch_one(&self.admin)
                .await?,
        )
    }
    pub async fn pid_waiting(&self, event: &str, prefix: &str) -> anyhow::Result<i32> {
        testkit::await_try(Duration::from_secs(8), async || {
            Ok(sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND wait_event=$1 AND query LIKE $2 AND datname=current_database()")
               .bind(event).bind(prefix).fetch_optional(&self.admin).await?)
        }).await
    }
}
pub(crate) async fn schema(
    admin: &PgPool,
    profile: &StorageProfile,
    provision: &str,
) -> anyhow::Result<()> {
    let mut tx = admin.begin().await?;
    sqlx::query("SET LOCAL ROLE ts_owner")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(profile.installation_sql()?.as_str()))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(provision))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) fn spec(d: &Definition, resolution: u64) -> anyhow::Result<SummarySpec> {
    let s = sample(d, "shape", 1, 1)?;
    Ok(SummarySpec::new(
        s.input().stream.clone(),
        s.input().series.clone(),
        NonZeroU64::new(resolution).ok_or(Error::InvalidInput)?,
        CoveragePolicy::ObservedOnly,
        None,
    )?)
}
pub(crate) fn window(lo: i64, hi: i64) -> anyhow::Result<Interval> {
    Ok(Interval::new(Timestamp::new(lo)?, Timestamp::new(hi)?)?)
}
pub(crate) fn plan(
    name: &str,
    action: MaintenanceAction,
    cap: u32,
) -> anyhow::Result<MaintenanceRequest> {
    Ok(MaintenanceRequest::new(
        id(name)?,
        action,
        MaintenanceBudget {
            rows: NonZeroU32::new(cap).ok_or(Error::InvalidInput)?,
            buckets: NonZeroU32::new(cap).ok_or(Error::InvalidInput)?,
        },
    )?)
}
pub(crate) async fn complete(store: &PgStore<Timer>, r: MaintenanceRequest) -> anyhow::Result<()> {
    let request = Authorized::<MaintenanceRequest>::verify(&authority(TENANT)?, r)?;
    complete_after(store, &request, None).await
}
pub(crate) async fn complete_after(
    store: &PgStore<Timer>,
    request: &Authorized<MaintenanceRequest>,
    mut after: Option<Continuation>,
) -> anyhow::Result<()> {
    for _ in 0..500 {
        match confirmed(store.step(request, after.as_ref(), deadline()?).await?)? {
            MaintenanceProgress::Complete { .. } => return Ok(()),
            MaintenanceProgress::More { next, .. } => after = Some(next),
            MaintenanceProgress::Blocked { reason } => {
                anyhow::bail!("maintenance blocked: {reason:?}")
            }
        }
    }
    anyhow::bail!("bounded fixture steps exhausted")
}
pub(crate) async fn aggregate(
    store: &PgStore<Timer>,
    spec: SummarySpec,
    lo: i64,
    hi: i64,
) -> anyhow::Result<AggregatePage> {
    let q = AggregateQuery::new(
        spec,
        window(lo, hi)?,
        QueryBudget {
            max_series: NonZeroU32::new(1).ok_or(Error::InvalidInput)?,
            max_points: NonZeroU32::new(100).ok_or(Error::InvalidInput)?,
        },
        AggregateOp::Mean,
    )?;
    Ok(store
        .aggregate(
            &Authorized::<AggregateQuery>::verify(&authority(TENANT)?, q)?,
            None,
            deadline()?,
        )
        .await?)
}
