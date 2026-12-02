/* rss-ci
[[risk_group]]
id = "saga-pg.journal"
owner_package = "rss-saga-postgres"
namespace = "journal"
no_default_features = true
owns_containers = true
test_inputs = ["tests/cases/journal.rs"]

[[risk_group]]
id = "saga-pg.fencing"
owner_package = "rss-saga-postgres"
namespace = "fencing"
no_default_features = true
owns_containers = true
test_inputs = ["tests/cases/fencing.rs"]

[[risk_group]]
id = "saga-pg.commit-unknown"
owner_package = "rss-saga-postgres"
namespace = "commit_unknown"
no_default_features = true
owns_containers = true
test_inputs = ["tests/cases/commit_unknown.rs"]

[[risk_group]]
id = "saga-pg.compensation-recovery"
owner_package = "rss-saga-postgres"
namespace = "compensation_recovery"
no_default_features = true
owns_containers = true
test_inputs = ["tests/cases/compensation_recovery.rs"]

[[risk_group]]
id = "saga-pg.tenant-isolation"
owner_package = "rss-saga-postgres"
namespace = "tenant_isolation"
no_default_features = true
owns_containers = true
test_inputs = ["tests/cases/tenant_isolation.rs"]

[[risk_group]]
id = "saga-pg.definition-registration"
owner_package = "rss-saga-postgres"
namespace = "definition_registration"
no_default_features = true
owns_containers = true
test_inputs = ["tests/cases/definition_registration.rs"]
*/
#[path = "../../../crates/saga/tests/support/mod.rs"]
pub mod core_fixture;
pub mod pg;
pub mod support;
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "cases/journal.rs"]
mod journal;
#[path = "cases/fencing.rs"]
mod fencing;
#[path = "cases/commit_unknown.rs"]
mod commit_unknown;
#[path = "cases/compensation_recovery.rs"]
mod compensation_recovery;
#[path = "cases/tenant_isolation.rs"]
mod tenant_isolation;
#[path = "cases/definition_registration.rs"]
mod definition_registration;
