/* rss-ci
[[risk_group]]
id = "projection.single"
owner_package = "rss-projection-postgres"
owns_containers = true
namespace = "single"
test_inputs = ["tests/cases/single.rs"]
[[risk_group]]
id = "projection.authority"
owner_package = "rss-projection-postgres"
owns_containers = true
namespace = "authority"
test_inputs = ["tests/cases/authority.rs"]
[[risk_group]]
id = "projection.batch"
owner_package = "rss-projection-postgres"
owns_containers = true
namespace = "batch"
inputs = ["src/execution/batch.rs"]
test_inputs = ["tests/cases/batch.rs"]
[[risk_group]]
id = "projection.journal_write"
owner_package = "rss-projection-postgres"
namespace = "journal_write"
owns_containers = true
test_inputs = ["tests/cases/journal_write.rs"]
[[risk_group]]
id = "projection.journal_page"
owner_package = "rss-projection-postgres"
namespace = "journal_page"
owns_containers = true
inputs = ["src/journal_page.sql"]
test_inputs = ["tests/cases/journal_page.rs"]
[[risk_group]]
id = "projection.ack_loss"
owner_package = "rss-projection-postgres"
namespace = "ack_loss"
owns_containers = true
inputs = ["src/execution/batch.rs", "src/journal_page.sql"]
test_inputs = ["tests/cases/ack_loss.rs"]
[[risk_group]]
id = "projection.crash"
owner_package = "rss-projection-postgres"
namespace = "crash"
owns_containers = true
test_inputs = ["tests/cases/crash.rs", "tests/cases/crash_worker.rs"]
[[risk_group]]
id = "projection.crash_worker"
owner_package = "rss-projection-postgres"
namespace = "crash_worker"
role = "child"
test_inputs = ["tests/cases/crash_worker.rs"]
*/
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "cases/support.rs"]
mod support;
#[path = "cases/single.rs"]
mod single;
#[path = "cases/authority.rs"]
mod authority;
#[path = "cases/batch.rs"]
mod batch;
#[path = "cases/journal_write.rs"]
mod journal_write;
#[path = "cases/journal_page.rs"]
mod journal_page;
#[path = "cases/ack_loss.rs"]
mod ack_loss;
#[path = "cases/crash.rs"]
mod crash;
#[path = "cases/crash_worker.rs"]
mod crash_worker;
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
