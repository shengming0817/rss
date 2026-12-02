/* rss-ci
[[risk_group]]
id = "audit.append"
owner_package = "rss-audit-postgres"
namespace = "append"
no_default_features = true
test_inputs = ["tests/base/append.rs"]
workspace_inputs = ["tests/ledger-postgres-integration/tests/support/pg_roles.rs"]

[[risk_group]]
id = "audit.page"
owner_package = "rss-audit-postgres"
namespace = "page"
no_default_features = true
test_inputs = ["tests/base/page.rs"]
inputs = ["src/page.sql"]
workspace_inputs = ["tests/ledger-postgres-integration/tests/support/pg_roles.rs"]

[[risk_group]]
id = "audit.access"
owner_package = "rss-audit-postgres"
namespace = "access"
no_default_features = true
test_inputs = ["tests/base/access.rs"]
workspace_inputs = ["tests/ledger-postgres-integration/tests/support/pg_roles.rs"]

[[risk_group]]
id = "audit.settlement"
owner_package = "rss-audit-postgres"
namespace = "settlement"
no_default_features = true
test_inputs = ["tests/base/settlement.rs"]
workspace_inputs = ["tests/ledger-postgres-integration/tests/support/pg_roles.rs", "tests/ledger-postgres-integration/tests/support/pg_barrier.rs"]
*/
#[path = "base/access.rs"]
mod access;
#[path = "base/append.rs"]
mod append;
#[path = "../../ledger-postgres-integration/tests/support/pg_barrier.rs"]
pub mod barrier;
#[path = "base/page.rs"]
mod page;
#[path = "../../ledger-postgres-integration/tests/support/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
#[path = "base/settlement.rs"]
mod settlement;
pub mod support;
