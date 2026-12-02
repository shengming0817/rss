/* rss-ci
[[risk_group]]
id = "webhook.https"
owner_package = "rss-transactional-messaging-webhook"
namespace = "https"
test_inputs = ["tests/https.rs"]

[[risk_group]]
id = "webhook.pool"
owner_package = "rss-transactional-messaging-webhook"
namespace = "pool"
test_inputs = ["tests/pool.rs"]

[[risk_group]]
id = "webhook.postgres"
owner_package = "rss-transactional-messaging-webhook"
owns_containers = true
namespace = "postgres"
test_inputs = ["tests/postgres.rs"]

[[risk_group]]
id = "webhook.examples"
owner_package = "rss-transactional-messaging-webhook"
owns_containers = true
namespace = "examples"
test_inputs = ["tests/examples.rs", "tests/postgres.rs"]
*/
mod examples;
mod https;
mod pool;
mod postgres;
#[path = "../../fixtures/message_recovery.rs"]
pub mod recovery_fixture;
#[path = "../src/bin/webhook/scenario.rs"]
mod scenario;
mod support;
