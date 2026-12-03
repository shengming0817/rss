use rss_reconcile::{Control, DurableStore, ResourceSet, Scope, Target, Timer};
use rss_reconcile_postgres::{PgClaim, PgStore};
use rss_request_context::TenantId;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub const SCHEMA: (&str, &str) = ("rss_reconcile", rss_reconcile_postgres::MIGRATION_SQL);
pub const LEASE: Duration = Duration::from_secs(60);

pub struct Clock(Instant);
impl Timer for Clock {
    #[allow(clippy::disallowed_methods, reason = "read the injected fixture clock")]
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
    async fn sleep_until(&self, deadline: Duration) {
        tokio::time::sleep_until(self.0 + deadline).await;
    }
}
pub struct Budget {
    clock: Clock,
    pub cancel: CancellationToken,
}
impl Default for Budget {
    #[allow(
        clippy::disallowed_methods,
        reason = "the fixture owns the injected monotonic origin"
    )]
    fn default() -> Self {
        Self {
            clock: Clock(Instant::now()),
            cancel: CancellationToken::new(),
        }
    }
}
impl Budget {
    pub fn control(&self) -> Control<'_, Clock> {
        Control::new(&self.clock, Duration::from_secs(38), &self.cancel)
    }
}
pub fn target(tenant: &str, scope: &str, entity: &str) -> anyhow::Result<Target> {
    Ok(Target::new(
        Scope::new(TenantId::parse(tenant)?, scope)?,
        entity,
    )?)
}
pub async fn wake(
    store: &PgStore,
    target: &Target,
    keys: &[&str],
    c: &Control<'_, Clock>,
) -> anyhow::Result<()> {
    store
        .wake(
            target,
            &ResourceSet::new(target.scope().tenant(), keys.iter().copied())?,
            c,
        )
        .await?;
    Ok(())
}
pub async fn claim(
    store: &PgStore,
    target: &Target,
    c: &Control<'_, Clock>,
) -> anyhow::Result<PgClaim> {
    let batch = store.claim_due(target.scope(), 1, 8, LEASE, c).await?;
    let [claimed]: [PgClaim; 1] = batch
        .claims
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected one claim for {}", target.entity()))?;
    anyhow::ensure!(claimed.target() == target, "unexpected claimed target");
    Ok(claimed)
}
