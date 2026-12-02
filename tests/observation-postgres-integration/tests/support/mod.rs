use crate::pg;
use rss_observation::*;
use rss_observation_postgres::{PgMaintenance, PgStore};
use rss_request_context::{Deadline, TenantId};
use std::time::{Duration, Instant};

pub const SCHEMA: (&str, &str) = ("rss_observation", rss_observation_postgres::MIGRATION_SQL);
pub struct Trusted;
impl Authority for Trusted {
    fn authorize(&self, _: Access<'_>) -> Result<(), Error> {
        // The test is the host issuing grants for its fixture.
        Ok(())
    }
}
#[derive(Clone, Copy)]
pub struct TestClock;
impl rss_observation::Clock for TestClock {
    #[allow(
        clippy::disallowed_methods,
        reason = "fixture supplies the monotonic clock"
    )]
    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}
pub fn deadline() -> Deadline {
    Deadline::at(TestClock.now() + Duration::from_secs(20))
}
pub async fn store(db: &pg::Database) -> anyhow::Result<PgStore<TestClock>> {
    Ok(PgStore::new(db.writer.clone(), TestClock, deadline()).await?)
}
pub fn scope(tenant: &str, object: &str, epoch: &str) -> anyhow::Result<Scope> {
    Ok(Scope::new(
        TenantId::parse(tenant)?,
        Id::new(object)?,
        Registration::new("registration")?,
        Id::new("source")?,
        Id::new("facts")?,
        Epoch::new(epoch)?,
    ))
}
pub async fn activate(
    store: &PgStore<TestClock>,
    scope: &Scope,
    previous: Option<u64>,
) -> anyhow::Result<u64> {
    Ok(store
        .activate(
            &LifecycleGrant::verify(&Trusted, scope.clone())?,
            previous,
            &Policy::new(1, 1, 86400)?,
            deadline(),
        )
        .await?)
}
pub fn report(scope: &Scope, id: &str, seq: u64, body: Body) -> anyhow::Result<VerifiedBatch> {
    let coverage = Coverage::new(
        Id::new("all")?,
        Id::new("v1")?,
        Id::new("catalog")?,
        Id::new("bytes")?,
    );
    Ok(VerifiedBatch::verify(
        &Trusted,
        scope.clone(),
        Batch::new(
            Id::new(id)?,
            seq,
            rss_contract::Timepoint::try_from(100)?,
            coverage,
            body,
        )?,
    )?)
}
pub fn snapshot(scope: &Scope, id: &str, seq: u64) -> anyhow::Result<VerifiedBatch> {
    report(scope, id, seq, Body::Snapshot(Vec::new()))
}
pub fn read(scope: &Scope) -> anyhow::Result<ReadGrant> {
    Ok(ReadGrant::verify(&Trusted, scope.clone())?)
}
pub async fn retire(store: &PgStore<TestClock>, scope: &Scope, revision: u64) -> Result<(), Error> {
    store
        .retire(
            &RetirementGrant::verify(&Trusted, scope.clone(), revision)?,
            deadline(),
        )
        .await
}
pub async fn maintenance(db: &pg::Database) -> anyhow::Result<PgMaintenance<TestClock>> {
    sqlx::raw_sql("REVOKE ALL ON ALL TABLES IN SCHEMA rss_observation FROM proof_reader; REVOKE EXECUTE ON FUNCTION rss_observation.reclaim(text,bigint,bigint,numeric,integer) FROM proof_writer; GRANT EXECUTE ON FUNCTION rss_observation.reclaim(text,bigint,bigint,numeric,integer) TO proof_reader").execute(&db.admin).await?;
    Ok(PgMaintenance::new(db.reader().await?, TestClock, deadline()).await?)
}
pub fn grant(scope: &Scope, cutoff: i64, through: i64) -> Result<MaintenanceGrant, Error> {
    MaintenanceGrant::verify(&Trusted, scope.clone(), cutoff, through)
}
/// Wait for the actual PostgreSQL retention horizon of the newest submitted row.
pub async fn eligible(db: &pg::Database) -> anyhow::Result<i64> {
    let cutoff: i64 = sqlx::query_scalar("SELECT max(received_at)+2 FROM rss_observation.batches")
        .fetch_one(&db.admin)
        .await?;
    sqlx::query("SELECT pg_sleep(greatest(0,$1::bigint-extract(epoch FROM clock_timestamp()))::double precision)").bind(cutoff).execute(&db.admin).await?;
    Ok(cutoff)
}
