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
*/
#[path = "../../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../support/mod.rs"]
pub mod support;
use support::*;
use rss_observation::*;
use rss_observation_postgres::PgStore;
use std::time::Duration;
#[path = "../support/source.rs"]
pub mod source_support;
use source_support::*;
use std::sync::Arc;
#[path = "../../../fixtures/pg_barrier.rs"]
pub mod barrier;
pub mod bridge;
mod handoff;
mod handoff_worker;
mod examples;
#[path = "../../../../crates/examples/src/observation/install.rs"]
mod installer;
