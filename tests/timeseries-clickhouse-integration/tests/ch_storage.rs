/* rss-ci
[[risk_group]]
id = "ch.publication"
owner_package = "rss-timeseries-clickhouse"
namespace = "publication"
owns_containers = true
inputs = ["src/read.rs", "src/page.rs", "src/write.rs", "src/write/admission.rs", "src/write/blocked_sample.sql", "src/write/publication.rs", "src/write/reserve_summaries.sql", "src/projection.rs"]
test_inputs = ["tests/publication/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.ch_ack"
owner_package = "rss-timeseries-clickhouse"
namespace = "ch_ack"
owns_containers = true
inputs = ["src/write.rs", "src/write/publication.rs", "src/projection.rs"]
test_inputs = ["tests/ch_ack/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.pg_ack"
owner_package = "rss-timeseries-clickhouse"
namespace = "pg_ack"
owns_containers = true
inputs = ["src/write.rs", "src/write/publication.rs"]
test_inputs = ["tests/pg_ack/"]
[[risk_group]]
id = "ch.crash"
owner_package = "rss-timeseries-clickhouse"
namespace = "crash"
owns_containers = true
inputs = ["src/write.rs", "src/write/publication.rs", "src/projection.rs"]
test_inputs = ["tests/crash/", "tests/crash_child/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.crash_child"
owner_package = "rss-timeseries-clickhouse"
namespace = "crash_child"
role = "child"
test_inputs = ["tests/crash_child/"]
[[risk_group]]
id = "ch.guard"
owner_package = "rss-timeseries-clickhouse"
namespace = "guard"
owns_containers = true
inputs = ["src/write.rs", "src/write/publication.rs", "src/projection.rs", "src/maintain/prune.rs", "src/maintain/recompute.rs"]
test_inputs = ["tests/guard/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.snapshot"
owner_package = "rss-timeseries-clickhouse"
namespace = "snapshot"
owns_containers = true
inputs = ["src/projection.rs", "src/page.rs", "src/read.rs", "src/aggregate.rs", "src/aggregate/", "src/visible_fences.sql", "src/cursor.rs", "src/maintain/recompute.rs"]
test_inputs = ["tests/snapshot/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.predecessor"
owner_package = "rss-timeseries-clickhouse"
namespace = "predecessor"
owns_containers = true
inputs = ["src/page.rs", "src/read.rs", "src/aggregate.rs", "src/aggregate/", "src/visible_fences.sql", "src/cursor.rs", "src/maintain/recompute.rs", "src/invalidation_targets.sql"]
test_inputs = ["tests/predecessor/"]
[[risk_group]]
id = "ch.late_write"
owner_package = "rss-timeseries-clickhouse"
namespace = "late_write"
owns_containers = true
inputs = ["src/page.rs", "src/write.rs", "src/write/admission.rs", "src/write/reserve_summaries.sql", "src/write/publication.rs", "src/aggregate.rs", "src/aggregate/", "src/maintain/recompute.rs", "src/projection.rs"]
test_inputs = ["tests/late_write/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.retention"
owner_package = "rss-timeseries-clickhouse"
namespace = "retention"
owns_containers = true
inputs = ["src/write.rs", "src/write/admission.rs", "src/write/blocked_sample.sql", "src/maintain/prune.rs", "src/read.rs", "src/aggregate.rs", "src/aggregate/", "src/visible_fences.sql", "src/invalidation_targets.sql"]
test_inputs = ["tests/retention/"]
[[risk_group]]
id = "ch.permissions"
owner_package = "rss-timeseries-clickhouse"
namespace = "permissions"
owns_containers = true
inputs = ["src/probe.rs", "src/control_probe.rs", "src/catalog.sql", "src/lifecycle.rs"]
test_inputs = ["tests/permissions/"]
[[risk_group]]
id = "ch.resources"
owner_package = "rss-timeseries-clickhouse"
namespace = "resources"
owns_containers = true
inputs = ["src/capacity.rs", "src/lifecycle.rs", "src/page.rs", "src/read.rs"]
test_inputs = ["tests/resources/", "tests/support/relay.rs"]
[[risk_group]]
id = "ch.scale"
owner_package = "rss-timeseries-clickhouse"
namespace = "scale"
role = "scale"
owns_containers = true
scale_inputs = ["src/write.rs", "src/install.rs"]
test_inputs = ["tests/scale/"]
[[risk_group]]
id = "ch.measurement"
owner_package = "rss-timeseries-clickhouse"
namespace = "measurement"
role = "measurement"
owns_containers = true
test_inputs = ["tests/measurement/"]
*/
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/relay.rs"]
mod relay;
use relay::{Point, Relay, Stage};
use rss_timeseries_clickhouse::ProjectionProgress;
include!("../../fixtures/timeseries_inputs.rs");
include!("support/store.rs");
mod ch_ack;
mod crash;
mod crash_child;
mod guard;
mod pg_ack;
mod publication;

mod late_write;
mod measurement;
mod permissions;
mod predecessor;
mod resources;
mod retention;
mod scale;
mod snapshot;
