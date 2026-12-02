/* rss-ci
[[risk_group]]
id = "observation-postgres.consumer"
owner_package = "rss-observation-postgres"
namespace = "examples"
owns_containers = true
test_inputs = ["tests/projection/examples.rs"]
inputs = ["src/projection.rs","src/projection/local.rs","src/projection/page.sql"]
[[risk_group]]
id = "observation-postgres.handoff"
owner_package = "rss-observation-postgres"
namespace = "handoff"
owns_containers = true
test_inputs = ["tests/projection/handoff.rs","tests/projection/bridge.rs","tests/projection/handoff_worker.rs"]
inputs = ["src/projection.rs","src/projection/local.rs","src/projection/page.sql","src/maintenance.rs"]
[[risk_group]]
id = "observation-postgres.handoff-worker"
owner_package = "rss-observation-postgres"
namespace = "handoff_worker"
owns_containers = false
role = "child"
[[risk_group]]
id = "observation-postgres.body-access"
owner_package = "rss-observation-postgres"
namespace = "body_access"
owns_containers = true
role = "scale"
test_inputs = ["tests/projection/body_access.rs","tests/projection/transfer.rs"]
scale_inputs = ["migrations/","src/projection/local.rs","src/projection/page.sql","src/projection.rs"]
[[risk_group]]
id = "observation-postgres.measurement"
owner_package = "rss-observation-postgres"
namespace = "measurement"
owns_containers = true
role = "measurement"
test_inputs = ["tests/projection/measurement.rs","tests/projection/transfer.rs","tests/projection/measurement_worker.rs"]
[[risk_group]]
id = "observation-postgres.measurement-worker"
owner_package = "rss-observation-postgres"
namespace = "measurement_worker"
owns_containers = false
role = "child"
*/
pub const SCHEMAS: &[(&str, &str)] = &[
    SCHEMA,
    ("rss_projection", rss_projection_postgres::MIGRATION_SQL),
];

mod body_access;
mod measurement;
mod measurement_worker;
#[path = "../../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../support/mod.rs"]
pub mod support;
mod transfer;
use rss_observation::*;
use rss_observation_postgres::PgStore;
use std::time::Duration;
use support::*;
#[path = "../support/source.rs"]
pub mod source_support;
use source_support::*;
use std::sync::Arc;
#[path = "../../../fixtures/pg_barrier.rs"]
pub mod barrier;
pub mod bridge;
mod examples;
mod handoff;
mod handoff_worker;
#[path = "../../../../crates/examples/src/observation/install.rs"]
mod installer;
