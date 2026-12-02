/* rss-ci
[[risk_group]]
id = "audit.append"
owner_package = "rss-audit-postgres"
owns_containers = true
namespace = "append"
no_default_features = true
test_inputs = ["tests/base/append.rs"]

[[risk_group]]
id = "audit.page"
owner_package = "rss-audit-postgres"
owns_containers = true
namespace = "page"
no_default_features = true
test_inputs = ["tests/base/page.rs"]
inputs = ["src/page.sql"]

[[risk_group]]
id = "audit.access"
owner_package = "rss-audit-postgres"
owns_containers = true
namespace = "access"
no_default_features = true
test_inputs = ["tests/base/access.rs"]
inputs = ["src/page.sql"]

[[risk_group]]
id = "audit.settlement"
owner_package = "rss-audit-postgres"
owns_containers = true
namespace = "settlement"
no_default_features = true
test_inputs = ["tests/base/settlement.rs"]
*/
#[path = "base/access.rs"]
mod access;
#[path = "base/append.rs"]
mod append;
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "base/page.rs"]
mod page;
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
#[path = "base/settlement.rs"]
mod settlement;
pub mod support;
