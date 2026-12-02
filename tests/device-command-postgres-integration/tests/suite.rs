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

[[risk_group]]
id = "device-command-postgres.authority"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "authority"
test_inputs = ["tests/authority/"]
inputs = ["src/supersede.rs"]

[[risk_group]]
id = "device-command-postgres.direct"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "direct"
test_inputs = ["tests/direct/"]

[[risk_group]]
id = "device-command-postgres.outbox"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "outbox"
test_inputs = ["tests/outbox/"]

[[risk_group]]
id = "device-command-postgres.inbox"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "inbox"
test_inputs = ["tests/inbox/"]

[[risk_group]]
id = "device-command-postgres.recovery"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "recovery"
test_inputs = ["tests/recovery/"]
*/
mod access;
mod authority;
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
mod direct;
mod examples;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
mod inbox;
mod outbox;
#[path = "../../fixtures/pg_clock.rs"]
mod pg_clock;
mod recovery;
mod support;
