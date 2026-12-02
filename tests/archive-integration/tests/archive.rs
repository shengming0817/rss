/* rss-ci
[[risk_group]]
id = "archive.consumer"
owner_package = "rss-transactional-messaging-recovery"
owns_containers = true
namespace = "examples"
test_inputs = ["tests/examples/"]
[[risk_group]]
id = "s3.archive.version"
owner_package = "rss-transactional-messaging-recovery-s3"
owns_containers = true
namespace = "versions"
test_inputs = ["tests/archive/versions.rs"]
[[risk_group]]
id = "archive.put-recovery"
owner_package = "rss-transactional-messaging-recovery"
owns_containers = true
namespace = "put_recovery"
test_inputs = ["tests/archive/put_recovery.rs"]
[[risk_group]]
id = "archive.expiry"
owner_package = "rss-transactional-messaging-recovery"
owns_containers = true
namespace = "expiry"
test_inputs = ["tests/archive/expiry.rs"]
[[risk_group]]
id = "pg.archive.cutover"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "cutover"
inputs = ["src/archive/repository.rs"]
test_inputs = ["tests/archive/cutover.rs"]
*/
#[path = "archive/combined.rs"]
mod combined;
#[path = "archive/cutover.rs"]
mod cutover;
#[path = "../../fixtures/recovery_dr.rs"]
mod dr_fixture;
mod examples;
#[path = "archive/expiry.rs"]
mod expiry;
#[path = "../../fixtures/message_fence.rs"]
pub mod fence_fixture;
#[path = "../../fixtures/recovery_example.rs"]
pub mod fixture;
#[path = "archive/put_recovery.rs"]
mod put_recovery;
#[path = "archive/s3.rs"]
mod s3;
#[path = "archive/versions.rs"]
mod versions;
