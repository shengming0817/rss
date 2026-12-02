/* rss-ci
[[risk_group]]
id = "mqtt.broker"
owner_package = "rss-mqtt"
owns_containers = true
namespace = "broker"
test_inputs = ["tests/scenarios/broker.rs"]
brokers = ["mqtt"]

[[risk_group]]
id = "mqtt.protocol"
owner_package = "rss-mqtt"
namespace = "protocol"
test_inputs = ["tests/scenarios/protocol.rs"]

[[risk_group]]
id = "mqtt.outbox"
owner_package = "rss-mqtt"
owns_containers = true
namespace = "outbox"
test_inputs = ["tests/scenarios/outbox.rs", "tests/scenarios/transactional.rs", "tests/scenarios/transactional_worker.rs"]
brokers = ["mqtt"]

[[risk_group]]
id = "mqtt.worker-terminal"
owner_package = "rss-mqtt"
namespace = "worker_terminal"
owns_containers = true
test_inputs = ["tests/scenarios/worker_terminal.rs", "tests/scenarios/transactional_worker.rs", "tests/scenarios/transactional.rs", "tests/scenarios/outbox.rs"]

[[risk_group]]
id = "mqtt.logging"
owner_package = "rss-mqtt"
namespace = "logging"
test_inputs = ["tests/scenarios/logging.rs"]

[[risk_group]]
id = "mqtt.examples"
owner_package = "rss-mqtt"
owns_containers = true
namespace = "examples"
test_inputs = ["tests/examples/"]

[[risk_group]]
id = "mqtt.restart"
owner_package = "rss-mqtt"
namespace = "restart"
test_inputs = ["tests/scenarios/restart.rs"]
owns_containers = true

[[risk_group]]
id = "mqtt.outbox-wire"
owner_package = "rss-mqtt"
namespace = "outbox_wire"
test_inputs = ["tests/scenarios/outbox_wire.rs"]
*/
#[path = "scenarios/protocol.rs"]
mod protocol;
mod support;

#[path = "scenarios/broker.rs"]
mod broker;
#[path = "scenarios/outbox.rs"]
mod outbox;
#[path = "scenarios/outbox_wire.rs"]
mod outbox_wire;
#[path = "scenarios/restart.rs"]
mod restart;
#[path = "scenarios/worker_terminal.rs"]
mod worker_terminal;

#[path = "scenarios/logging.rs"]
mod logging;

mod examples;

#[allow(clippy::expect_used)] // reason: explicit fixture coordinates are validated before exercising the provider.
fn execution(
    tenant: rss_request_context::TenantId,
    epoch: i64,
) -> rss_transactional_messaging::fence::ExecutionBinding {
    use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
    ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).expect("fixture storage"),
        tenant,
        Epoch::new(epoch).expect("fixture epoch"),
    )
}

#[allow(clippy::expect_used)] // reason: independently selected fixture tenant, not envelope authority.
fn fixture_tenant() -> rss_request_context::TenantId {
    rss_request_context::TenantId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")
        .expect("fixture tenant")
}
