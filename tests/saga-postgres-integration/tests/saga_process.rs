/* rss-ci
[[risk_group]]
id = "saga.process-recovery"
owner_package = "rss-saga"
namespace = "recovery"
no_default_features = true
features = ["redis-effect"]
owns_containers = true
test_inputs = ["tests/process/"]

[[risk_group]]
id = "saga.process-child"
owner_package = "rss-saga"
namespace = "worker"
no_default_features = true
features = ["redis-effect"]
role = "child"
test_inputs = ["tests/process/worker.rs", "tests/process/effect.rs"]
*/
#[path = "../../../crates/saga/tests/support/mod.rs"]
pub mod core_fixture;
pub mod pg;
pub mod support;
#[path = "process/effect.rs"]
mod effect;
#[path = "process/worker.rs"]
mod worker;
#[path = "process/recovery.rs"]
mod recovery;
