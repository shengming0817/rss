/* rss-ci
[[risk_group]]
id = "projection.single"
owner_package = "rss-projection-postgres"
owns_containers = true
namespace = "single"
test_inputs = ["tests/cases/single.rs"]
[[risk_group]]
id = "projection.authority"
owner_package = "rss-projection-postgres"
owns_containers = true
namespace = "authority"
test_inputs = ["tests/cases/authority.rs"]
[[risk_group]]
id = "projection.batch"
owner_package = "rss-projection-postgres"
owns_containers = true
namespace = "batch"
inputs = ["src/execution/batch.rs"]
test_inputs = ["tests/cases/batch.rs"]
*/
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "cases/support.rs"]
mod support;
#[path = "cases/single.rs"]
mod single;
#[path = "cases/authority.rs"]
mod authority;
#[path = "cases/batch.rs"]
mod batch;
