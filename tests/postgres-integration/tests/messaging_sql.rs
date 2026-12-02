/* rss-ci
[[risk_group]]
id = "pg.sql.wire"
owner_package = "rss-transactional-messaging-postgres"
namespace = "wire"
test_inputs = ["tests/messaging/wire.rs"]
workspace_inputs = ["crates/transactional-messaging/message-wire-v1-vector.json"]
inputs = ["src/grants-consumer.sql"]

[[risk_group]]
id = "pg.sql.tenant"
owner_package = "rss-transactional-messaging-postgres"
namespace = "tenant"
test_inputs = ["tests/messaging/tenant.rs"]
inputs = ["src/grants-consumer.sql"]

[[risk_group]]
id = "pg.sql.latin1"
owner_package = "rss-transactional-messaging-postgres"
namespace = "latin1"
test_inputs = ["tests/messaging/latin1.rs"]
inputs = ["src/grants-consumer.sql"]
*/
#[path = "messaging/db.rs"]
pub mod db;
#[path = "messaging/wire.rs"]
mod wire;
#[path = "messaging/tenant.rs"]
mod tenant;
#[path = "messaging/latin1.rs"]
mod latin1;
