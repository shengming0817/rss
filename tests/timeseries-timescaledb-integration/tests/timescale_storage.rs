/* rss-ci
[[risk_group]]
id = "timescale.shared-isolation"
owner_package = "rss-timeseries-postgres"
namespace = "shared"
inputs = ["src/prepare.rs", "src/prepare/", "src/timescale/probe.rs", "src/timescale/install.rs", "src/timescale/native_catalog.sql"]
test_inputs = ["tests/shared/"]
[[risk_group]]
id = "timescale.native-admission"
owner_package = "rss-timeseries-postgres"
namespace = "admission"
inputs = ["src/prepare.rs", "src/prepare/", "src/timescale/probe.rs", "src/timescale/install.rs", "src/timescale/native_catalog.sql"]
test_inputs = ["tests/admission/"]
[[risk_group]]
id = "timescale.native-publication"
owner_package = "rss-timeseries-postgres"
namespace = "publication"
inputs = ["src/maintain/native.rs", "src/timescale/native.sql"]
test_inputs = ["tests/publication/"]
[[risk_group]]
id = "timescale.columnstore"
owner_package = "rss-timeseries-postgres"
namespace = "conversion"
inputs = ["src/timescale/columnstore.rs"]
test_inputs = ["tests/conversion/"]
*/
#[path = "../../fixtures/timeseries_store.rs"]
mod fixture;
use fixture::*;
use rss_timeseries_postgres::timescale::{DedicatedTenant, Hypertable, StorageFormat};
mod admission;
mod conversion;
mod publication;
mod shared;

async fn database(a: testkit::NetworkAttachment<'_>) -> anyhow::Result<testkit::PgTlsFixture> {
    testkit::timescaledb_tls(a, testkit::PgTlsServerIdentity::MatchingHost).await
}
async fn install(
    admin: &PgPool,
    p: &StorageProfile,
    base: &PgConnectOptions,
) -> anyhow::Result<Option<PgPool>> {
    sqlx::query("CREATE EXTENSION IF NOT EXISTS timescaledb")
        .execute(admin)
        .await?;
    let mut grants = String::from(
        "GRANT USAGE ON SCHEMA rss_timeseries TO ts_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_timeseries TO ts_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_timeseries TO ts_runtime; REVOKE EXECUTE ON FUNCTION rss_timeseries.integer_now() FROM ts_runtime;",
    );
    let dedicated = matches!(p, StorageProfile::TimescaleDedicatedTenant(_));
    if dedicated {
        grants
            .push_str(" REVOKE EXECUTE ON FUNCTION rss_timeseries.project_gauge() FROM ts_runtime");
    }
    schema(admin, p, &grants).await?;
    if dedicated {
        let owner = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(|c, _| {
                Box::pin(async move {
                    sqlx::query("SET ROLE ts_owner").execute(c).await?;
                    Ok(())
                })
            })
            .connect_with(
                base.clone()
                    .username("ts_migrator")
                    .password("fixture-only"),
            )
            .await?;
        return Ok(Some(owner));
    }
    Ok(None)
}
fn connections(pool: &PgPool, owner: Option<&PgPool>) -> StoreConnections {
    match owner {
        Some(o) => StoreConnections::Native {
            runtime: pool.clone(),
            maintenance: o.clone(),
        },
        None => StoreConnections::Runtime(pool.clone()),
    }
}
async fn deployment(name: &str, native: bool) -> anyhow::Result<Fixture> {
    let chunk = Hypertable::new(NonZeroU64::new(100).ok_or(Error::InvalidInput)?)?;
    let profile = if native {
        StorageProfile::TimescaleDedicatedTenant(DedicatedTenant::new(
            TenantId::parse(TENANT)?,
            chunk,
            &[NonZeroU64::new(10).ok_or(Error::InvalidInput)?],
        )?)
    } else {
        StorageProfile::TimescaleSharedRls(chunk)
    };
    let mut caps = limits()?;
    caps.max_prepare_batches = NonZeroU32::MIN;
    caps.max_prepare_waiters = 0;
    Fixture::open(name, profile, caps).await
}
async fn check_single_slot(f: &Fixture, b: &Batch) -> anyhow::Result<()> {
    let lease = f.pool.acquire().await?;
    let mut held = Box::pin(f.write(b));
    tokio::select! {biased; r=&mut held=>anyhow::bail!("unexpected write result {r:?}"),()=std::future::ready(())=>{}}
    assert_eq!(f.write(b).await.err(), Some(Error::Overloaded));
    drop(held);
    drop(lease);
    let Outcome::Accepted(first) = f.write(b).await? else {
        anyhow::bail!("refused attempt left a receipt")
    };
    let q = Authorized::<ReceiptQuery>::verify(
        &Product(b.stream().scope().tenant()),
        receipt_query(b)?,
    )?;
    let Lookup::Found(receipt) = f.reopen().await?.receipt(&q, deadline()?).await? else {
        anyhow::bail!("missing durable receipt")
    };
    let Outcome::Replay(replay) = f.write(b).await? else {
        anyhow::bail!("expected original receipt")
    };
    for r in [&receipt, &replay] {
        assert_eq!(r.received_at(), first.received_at());
        assert_eq!(r.replay_until(), first.replay_until());
        assert_eq!(r.identity().digest, b.digest()?);
        assert_eq!(
            (r.new_samples(), r.replayed_samples()),
            (b.samples().len() as u32, 0)
        );
    }
    Ok(())
}
