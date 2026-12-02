/* rss-ci
[[risk_group]]
id = "observation-postgres.receive"
owner_package = "rss-observation-postgres"
namespace = "receive"
no_default_features = true
owns_containers = true
test_inputs = ["tests/base/receive.rs"]
[[risk_group]]
id = "observation-postgres.receipt"
owner_package = "rss-observation-postgres"
namespace = "receipt"
no_default_features = true
owns_containers = true
test_inputs = ["tests/base/receipt.rs"]
inputs = ["src/probe.rs","src/catalog.sql"]
[[risk_group]]
id = "observation-postgres.journal"
owner_package = "rss-observation-postgres"
namespace = "journal"
no_default_features = true
owns_containers = true
test_inputs = ["tests/base/journal.rs"]
[[risk_group]]
id = "observation-postgres.retirement"
owner_package = "rss-observation-postgres"
namespace = "retirement"
no_default_features = true
owns_containers = true
test_inputs = ["tests/base/retirement.rs"]
inputs = ["src/maintenance.rs"]
[[risk_group]]
id = "observation-postgres.retention-access"
owner_package = "rss-observation-postgres"
namespace = "retention_access"
no_default_features = true
owns_containers = true
role = "scale"
test_inputs = ["tests/base/retention_access.rs"]
scale_inputs = ["migrations/","src/maintenance.rs"]
scale_excludes = ["src/projection/","src/projection.rs"]
*/
#[path = "../../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../support/plan.rs"]
mod plan;
mod retention_access;
#[path = "../support/mod.rs"]
pub mod support;
use rss_observation::*;
use rss_observation_postgres::PgStore;
use std::time::Duration;
use support::*;
#[path = "../../../fixtures/pg_barrier.rs"]
pub mod barrier;
mod journal;
mod receipt;
mod receive;
mod retirement;

async fn block_commit(
    db: &pg::Database,
) -> anyhow::Result<(sqlx::Transaction<'static, sqlx::Postgres>, i32)> {
    sqlx::raw_sql("CREATE FUNCTION public.hold_batch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(3466); RETURN NEW; END $$;
          CREATE CONSTRAINT TRIGGER wait_batch AFTER INSERT ON rss_observation.batches DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.hold_batch()").execute(&db.admin).await?;
    let mut gate = db.admin.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(3466)")
        .execute(&mut *gate)
        .await?;
    let gate_pid = barrier::pid(&mut gate).await?;
    Ok((gate, gate_pid))
}
