/* rss-ci
[[risk_group]]
id = "saga-pg.journal"
owner_package = "rss-saga-postgres"
namespace = "journal"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/cases/journal.rs"]

[[risk_group]]
id = "saga-pg.fencing"
owner_package = "rss-saga-postgres"
namespace = "fencing"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/cases/fencing.rs"]

[[risk_group]]
id = "saga-pg.commit-unknown"
owner_package = "rss-saga-postgres"
namespace = "commit_unknown"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/cases/commit_unknown.rs"]

[[risk_group]]
id = "saga-pg.compensation-recovery"
owner_package = "rss-saga-postgres"
namespace = "compensation_recovery"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/cases/compensation_recovery.rs"]

[[risk_group]]
id = "saga-pg.tenant-isolation"
owner_package = "rss-saga-postgres"
namespace = "tenant_isolation"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/cases/tenant_isolation.rs"]

[[risk_group]]
id = "saga-pg.definition-registration"
owner_package = "rss-saga-postgres"
namespace = "definition_registration"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/cases/definition_registration.rs"]
*/
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "cases/commit_unknown.rs"]
mod commit_unknown;
#[path = "cases/compensation_recovery.rs"]
mod compensation_recovery;
use saga_test_support as core_fixture;
#[path = "cases/definition_registration.rs"]
mod definition_registration;
#[path = "cases/fencing.rs"]
mod fencing;
#[path = "cases/journal.rs"]
mod journal;
pub mod pg;
pub mod support;
#[path = "cases/tenant_isolation.rs"]
mod tenant_isolation;
