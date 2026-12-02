/* rss-ci
[[risk_group]]
id = "saga.measure-history"
owner_package = "rss-saga"
namespace = "history"
role = "measurement"
no_default_features = true
owns_containers = true
test_inputs = ["tests/measurement/history.rs","tests/measurement/recipe.rs"]

[[risk_group]]
id = "saga.measure-registration"
owner_package = "rss-saga-postgres"
namespace = "registration"
role = "measurement"
no_default_features = true
owns_containers = true
test_inputs = ["tests/measurement/registration.rs","tests/measurement/recipe.rs"]
*/
//! CI_MEASUREMENT uses a comparison commit, a load and the observed PG server_version_num.
//! History load: {"history_entries":1000,"steps":32}. Registration load:
//! {"populations":[100,1000,10000],"registrations":32}. Configuration: {"pg_version_num":170006}.
//! Repeat at the comparison revision with identical inputs and retain the printed observations.
#[path = "../../../crates/saga/tests/support/mod.rs"]
pub mod core_fixture;
#[path = "measurement/history.rs"]
mod history;
pub mod pg;
#[path = "measurement/recipe.rs"]
mod recipe;
#[path = "measurement/registration.rs"]
mod registration;
pub mod support;
