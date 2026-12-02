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
inputs = ["src/supersede.rs"]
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
test_inputs = ["tests/inbox/", "tests/support/publish.rs"]

[[risk_group]]
id = "device-command-postgres.recovery"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "recovery"
test_inputs = ["tests/recovery/", "tests/support/publish.rs"]

[[risk_group]]
id = "device-command-postgres.recovery-scale"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "recovery_scale"
test_inputs = ["tests/recovery_scale/", "tests/support/volume.rs", "tests/support/publish.rs"]
role = "scale"
scale_inputs = ["src/store.rs", "src/persistence.rs", "migrations/0001_create_device_command.sql"]

[[risk_group]]
id = "device-command-postgres.authority-cost"
owner_package = "rss-device-command-postgres"
owns_containers = true
namespace = "authority_cost"
test_inputs = ["tests/authority_cost/", "tests/support/volume.rs"]
role = "measurement"
inputs = ["src/supersede.rs"]
*/
mod access;
mod authority;
mod authority_cost;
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
mod recovery_scale;
mod support;
