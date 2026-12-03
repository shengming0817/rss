/* rss-ci
[[risk_group]]
id = "reconcile-postgres.claim"
owner_package = "rss-reconcile-postgres"
owns_containers = true
namespace = "claim"
no_default_features = true
test_inputs = ["tests/base/claim.rs"]

[[risk_group]]
id = "reconcile-postgres.resources"
owner_package = "rss-reconcile-postgres"
owns_containers = true
namespace = "resources"
no_default_features = true
test_inputs = ["tests/base/resources.rs"]

[[risk_group]]
id = "reconcile-postgres.scan"
owner_package = "rss-reconcile-postgres"
owns_containers = true
namespace = "scan"
no_default_features = true
test_inputs = ["tests/base/scan.rs"]

[[risk_group]]
id = "reconcile-postgres.transaction"
owner_package = "rss-reconcile-postgres"
owns_containers = true
namespace = "transaction"
no_default_features = true
test_inputs = ["tests/base/transaction.rs"]
*/
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "base/claim.rs"]
mod claim;
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "base/resources.rs"]
mod resources;
#[path = "base/scan.rs"]
mod scan;
pub mod support;
#[path = "base/transaction.rs"]
mod transaction;
