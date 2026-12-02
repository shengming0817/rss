/* rss-ci
[[risk_group]]
id = "webhook.https"
owner_package = "rss-transactional-messaging-webhook"
namespace = "https"

[[risk_group]]
id = "webhook.pool"
owner_package = "rss-transactional-messaging-webhook"
namespace = "pool"

[[risk_group]]
id = "webhook.postgres"
owner_package = "rss-transactional-messaging-webhook"
namespace = "postgres"

[[risk_group]]
id = "webhook.examples"
owner_package = "rss-transactional-messaging-webhook"
namespace = "examples"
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
