/* rss-ci
[[risk_group]]
id = "ledger.append"
owner_package = "rss-ledger-postgres"
owns_containers = true
namespace = "append"
no_default_features = true
test_inputs = ["tests/base/append.rs"]
inputs = ["src/append.rs"]

[[risk_group]]
id = "ledger.window"
owner_package = "rss-ledger-postgres"
owns_containers = true
namespace = "window"
no_default_features = true
test_inputs = ["tests/base/window.rs"]
inputs = ["src/window.sql"]

[[risk_group]]
id = "ledger.access"
owner_package = "rss-ledger-postgres"
owns_containers = true
namespace = "access"
no_default_features = true
test_inputs = ["tests/base/access.rs"]
inputs = ["src/window.sql"]

[[risk_group]]
id = "ledger.settlement"
owner_package = "rss-ledger-postgres"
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
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
#[path = "base/settlement.rs"]
mod settlement;
pub mod support;
#[path = "base/window.rs"]
mod window;
