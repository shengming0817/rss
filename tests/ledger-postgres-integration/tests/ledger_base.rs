/* rss-ci
[[risk_group]]
id = "ledger.append"
owner_package = "rss-ledger-postgres"
namespace = "append"
no_default_features = true
test_inputs = ["tests/base/append.rs"]
inputs = ["src/append.rs"]

[[risk_group]]
id = "ledger.window"
owner_package = "rss-ledger-postgres"
namespace = "window"
no_default_features = true
test_inputs = ["tests/base/window.rs"]
inputs = ["src/window.sql"]

[[risk_group]]
id = "ledger.access"
owner_package = "rss-ledger-postgres"
namespace = "access"
no_default_features = true
test_inputs = ["tests/base/access.rs"]

[[risk_group]]
id = "ledger.settlement"
owner_package = "rss-ledger-postgres"
namespace = "settlement"
no_default_features = true
test_inputs = ["tests/base/settlement.rs"]
*/
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
pub mod support;
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "base/append.rs"]
mod append;
#[path = "base/window.rs"]
mod window;
#[path = "base/access.rs"]
mod access;
#[path = "base/settlement.rs"]
mod settlement;

