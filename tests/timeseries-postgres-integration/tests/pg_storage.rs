/* rss-ci
[[risk_group]]
id = "pg.admission"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "admission"
inputs = ["src/write.rs", "src/write/", "src/definition.rs"]
test_inputs = ["tests/admission/"]
[[risk_group]]
id = "pg.settlement"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "settlement"
inputs = ["src/write.rs", "src/write/"]
test_inputs = ["tests/settlement/"]
[[risk_group]]
id = "pg.capacity"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "capacity"
inputs = ["src/write.rs", "src/prepare.rs", "src/prepare/"]
test_inputs = ["tests/capacity/"]
[[risk_group]]
id = "pg.isolation"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "isolation"
inputs = ["src/read.rs", "src/read/query.rs", "src/probe.rs", "src/probe.sql", "src/catalog.sql"]
test_inputs = ["tests/isolation/"]
[[risk_group]]
id = "pg.pages"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "pages"
inputs = ["src/read.rs", "src/read/query.rs"]
test_inputs = ["tests/pages/"]
[[risk_group]]
id = "pg.rollup"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "rollup"
inputs = ["src/write.rs", "src/write/", "src/aggregate.rs", "src/aggregate/", "src/maintain/recompute.rs", "src/read.rs", "src/read/query.rs"]
test_inputs = ["tests/rollup/"]
[[risk_group]]
id = "pg.lifecycle"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "lifecycle"
inputs = ["src/read.rs", "src/read/query.rs", "src/maintain/prune.rs"]
test_inputs = ["tests/lifecycle/"]
[[risk_group]]
id = "pg.scale-expiry"
owner_package = "rss-timeseries-postgres"
owns_containers = true
role = "scale"
namespace = "cost::expiry"
scale_inputs = ["src/maintain/prune.rs", "migrations/functions.sql", "migrations/tables.sql"]
test_inputs = ["tests/cost/expiry.rs", "tests/cost/mod.rs"]
scale_excludes = ["src/timescale/", "src/maintain/native.rs"]
[[risk_group]]
id = "pg.scale-invalidation"
owner_package = "rss-timeseries-postgres"
owns_containers = true
role = "scale"
namespace = "cost::invalidation"
scale_inputs = ["src/write.rs", "src/write/", "src/aggregate.rs", "src/maintain/recompute.rs", "migrations/admission.sql", "migrations/functions.sql", "migrations/tables.sql"]
test_inputs = ["tests/cost/invalidation.rs", "tests/cost/mod.rs"]
scale_excludes = ["src/timescale/", "src/maintain/native.rs"]
[[risk_group]]
id = "pg.scale-density"
owner_package = "rss-timeseries-postgres"
owns_containers = true
role = "scale"
namespace = "cost::density"
scale_inputs = ["src/aggregate.rs", "src/aggregate/", "src/read/query.rs", "src/maintain/recompute.rs", "migrations/tables.sql"]
test_inputs = ["tests/cost/density.rs", "tests/cost/mod.rs"]
scale_excludes = ["src/timescale/", "src/maintain/native.rs"]
[[risk_group]]
id = "pg.write-measurement"
owner_package = "rss-timeseries-postgres"
owns_containers = true
role = "measurement"
namespace = "measurement"
test_inputs = ["tests/measurement/"]
*/
#[path = "../../fixtures/timeseries_store.rs"]
mod fixture;
use fixture::*;

mod admission;
mod capacity;
mod cost;
mod isolation;
mod lifecycle;
mod measurement;
mod pages;
mod rollup;
mod settlement;
async fn database(a: testkit::NetworkAttachment<'_>) -> anyhow::Result<testkit::PgTlsFixture> {
    testkit::postgres_tls(a, testkit::PgTlsServerIdentity::MatchingHost).await
}
async fn install(
    admin: &PgPool,
    p: &StorageProfile,
    _base: &PgConnectOptions,
) -> anyhow::Result<Option<PgPool>> {
    schema(
        admin,
        p,
        &format!("SELECT rss_timeseries.create_partition(0,100); {GRANTS}"),
    )
    .await?;
    Ok(None)
}
fn connections(pool: &PgPool, _: Option<&PgPool>) -> StoreConnections {
    StoreConnections::Runtime(pool.clone())
}
async fn postgres(name: &str) -> anyhow::Result<Fixture> {
    Fixture::open(name, StorageProfile::PostgreSQL, limits()?).await
}

fn assert_same_receipt(a: &Receipt, b: &Receipt) {
    assert_eq!(a.identity().stream, b.identity().stream);
    assert_eq!(a.identity().batch_id, b.identity().batch_id);
    assert_eq!(a.identity().digest, b.identity().digest);
    assert_eq!(a.received_at(), b.received_at());
    assert_eq!(a.replay_until(), b.replay_until());
    assert_eq!(
        (a.new_samples(), a.replayed_samples()),
        (b.new_samples(), b.replayed_samples())
    );
}
