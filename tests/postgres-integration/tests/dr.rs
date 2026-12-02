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
use rss_transactional_messaging_postgres::PgDrStore;
use rss_transactional_messaging_recovery::{OperationId, Version, authorize_dr, dr::*};
use support::*;
async fn connect(f: &fixture::Fixture, storage: StorageIdentity) -> Result<PgDrStore> {
    Ok(PgDrStore::connect(f.config("dr_operator")?, Timer, storage).await?)
}
async fn setup(f: &fixture::Fixture) -> Result<PgDrStore> {
    sqlx::raw_sql("CREATE ROLE dr_operator LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS;
        GRANT USAGE ON SCHEMA rss_transactional_messaging TO dr_operator;
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.check_execution(),rss_transactional_messaging.apply_dr(uuid,bytea,text,jsonb,jsonb,bigint),rss_transactional_messaging.read_dr(uuid,bytea) TO dr_operator;").execute(&f.admin).await?;
    connect(f, binding(1)?.storage()).await
}
fn published(id: &str) -> Result<Member> {
    let m = message(binding(1)?.tenant(), id)?;
    Ok(Member::Outbox {
        message: m.envelope().id().clone(),
        fingerprint: m.fingerprint(),
        version: Version::new(1)?,
    })
}
async fn plan(
    bound: ExecutionBinding,
    op: OperationId,
    members: Vec<Member>,
) -> Result<AuthorizedPlan> {
    let p = Plan::new(
        bound.tenant(),
        op,
        bound.storage(),
        bound.epoch(),
        RestoreEvidence::new([3; 32], [4; 32])?,
        members,
    )?;
    Ok(authorize_dr(&Allow, p, &Timer, cutoff()?).await?)
}
