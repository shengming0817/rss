/* rss-ci
[[risk_group]]
id = "pg.recovery"
owner_package = "rss-transactional-messaging-recovery"
owns_containers = true
*/
#[path = "recovery/examples.rs"]
mod examples;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
