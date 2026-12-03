/* rss-ci
[[risk_group]]
id = "pg.recovery"
owner_package = "rss-transactional-messaging-recovery"
namespace = "examples"
owns_containers = true
test_inputs = ["tests/recovery/examples.rs"]
[[risk_group]]
id = "pg.recovery.receipt"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "receipts"
inputs = ["src/recovery/mutation.rs"]
test_inputs = ["tests/recovery/receipts.rs"]
[[risk_group]]
id = "pg.recovery.window"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "window"
inputs = ["src/recovery/mutation.rs"]
test_inputs = ["tests/recovery/window.rs"]
[[risk_group]]
id = "pg.archive.purge-policy"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "archive_policy"
test_inputs = ["tests/recovery/archive_policy.rs"]
*/
#[path = "recovery/archive_policy.rs"]
mod archive_policy;
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "recovery/examples.rs"]
mod examples;
#[path = "../../fixtures/message_fence.rs"]
pub mod fence_fixture;
#[path = "../../fixtures/recovery_example.rs"]
pub mod fixture;
#[path = "recovery/receipts.rs"]
mod receipts;
#[path = "recovery/support.rs"]
pub mod support;
#[path = "recovery/window.rs"]
mod window;
