/* rss-ci
[[risk_group]]
id = "device-command-postgres.consumer"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "examples"
test_inputs = ["tests/examples/"]
inputs = ["src/supersede.rs"]

[[risk_group]]
id = "device-command-postgres.access"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "access"
test_inputs = ["tests/access/"]
*/
mod examples;
mod access;
mod support;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
#[path = "../../fixtures/pg_clock.rs"]
mod pg_clock;
