/* rss-ci
[[risk_group]]
id = "pg.outbox.order"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "ordering"
test_inputs = ["tests/messaging/ordering.rs"]

[[risk_group]]
id = "pg.outbox.progress"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "progress"
test_inputs = ["tests/messaging/progress.rs"]
inputs = ["src/grants-consumer.sql"]

[[risk_group]]
id = "pg.outbox.head-plan"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "head_plan"
test_inputs = ["tests/messaging/head_plan.rs", "tests/messaging/plan_rows.rs"]

[[risk_group]]
id = "pg.outbox.settlement"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "outbox_settlement"
test_inputs = ["tests/messaging/outbox_settlement.rs"]
inputs = ["src/grants-consumer.sql"]

[[risk_group]]
id = "pg.inbox.settlement"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "inbox_settlement"
test_inputs = ["tests/messaging/inbox_settlement.rs", "tests/messaging/effect.rs"]
inputs = ["src/grants-consumer.sql"]
*/
#[path = "messaging/db.rs"]
pub mod db;
#[path = "messaging/effect.rs"]
mod effect;
#[path = "messaging/head_plan.rs"]
mod head_plan;
#[path = "messaging/inbox_settlement.rs"]
mod inbox_settlement;
#[path = "messaging/ordering.rs"]
mod ordering;
#[path = "messaging/outbox_settlement.rs"]
mod outbox_settlement;
#[path = "messaging/progress.rs"]
mod progress;
