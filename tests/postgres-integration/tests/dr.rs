/* rss-ci
[[risk_group]]
id = "pg.dr.install"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "install"
test_inputs = ["tests/dr/install.rs"]
[[risk_group]]
id = "pg.dr.progress"
owner_package = "rss-transactional-messaging-postgres"
owns_containers = true
namespace = "progress"
test_inputs = ["tests/dr/progress.rs"]
*/
#[path = "../../fixtures/pg_barrier.rs"]
pub mod barrier;
#[path = "messaging/effect.rs"]
pub mod effect;
#[path = "../../fixtures/message_fence.rs"]
pub mod fence_fixture;
#[path = "../../fixtures/recovery_example.rs"]
pub mod fixture;
#[path = "dr/install.rs"]
mod install;
#[path = "dr/progress.rs"]
mod progress;
#[path = "recovery/support.rs"]
pub mod support;

use anyhow::Result;
use rss_examples::{recovery::Timer, sample_message::message};
use rss_transactional_messaging::fence::{ExecutionBinding, StorageIdentity};
use rss_transactional_messaging_recovery::{OperationId, Version, authorize_dr, dr::*};
use support::*;
#[path = "../../fixtures/recovery_dr.rs"]
mod dr_fixture;
use dr_fixture::{connect, plan, setup};
fn published(id: &str) -> Result<Member> {
    let m = message(binding(1)?.tenant(), id)?;
    Ok(Member::Outbox {
        message: m.envelope().id().clone(),
        fingerprint: m.fingerprint(),
        version: Version::new(1)?,
    })
}
