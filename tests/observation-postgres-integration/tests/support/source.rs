use super::*;
use rss_observation_postgres::PgSource;
use rss_projection::{Control, Event, PageBudget, ReadPage, SourceScope, Timer};
use rss_request_context::TenantId;
use std::sync::Arc;
use std::time::Instant;
use tokio_util::sync::CancellationToken;
pub struct Budget {
    start: Instant,
    cancel: CancellationToken,
}
impl Default for Budget {
    fn default() -> Self {
        Self {
            start: TestClock.now(),
            cancel: CancellationToken::new(),
        }
    }
}
impl Timer for Budget {
    fn now(&self) -> Duration {
        TestClock.now() - self.start
    }
    async fn sleep_until(&self, end: Duration) {
        tokio::time::sleep_until((self.start + end).into()).await
    }
}
impl Budget {
    pub fn control(&self) -> Control<'_, Self> {
        Control::new(self, self.now() + Duration::from_secs(30), &self.cancel)
    }
}
pub fn source(
    store: Arc<PgStore<TestClock>>,
    tenant: &str,
    bytes: u32,
) -> anyhow::Result<PgSource<TestClock>> {
    let tenant = TenantId::parse(tenant)?;
    Ok(PgSource::new(
        store,
        JournalReadGrant::verify(&Trusted, tenant)?,
        SourceScope::new(tenant, "rss.observation.v1")?,
        bytes,
    )?)
}
pub fn page(rows: u32) -> anyhow::Result<PageBudget> {
    Ok(PageBudget::new(rows, Event::MAX_PAYLOAD_BYTES)?)
}
pub fn events<T>(page: ReadPage<T>) -> anyhow::Result<Vec<T>> {
    match page {
        ReadPage::Events(items) => Ok(items),
        ReadPage::Blocked {
            position,
            required_bytes,
        } => anyhow::bail!(
            "unexpected blocked position {position:?} requiring {required_bytes} bytes"
        ),
    }
}
pub fn large_report(scope: &Scope, id: &str, seq: u64) -> anyhow::Result<VerifiedBatch> {
    let changes = (0..16)
        .map(|n| Ok(Change::upsert(Id::new(n.to_string())?, vec![240; 65_000])))
        .collect::<Result<Vec<_>, Error>>()?;
    let batch = report(scope, id, seq, Body::Snapshot(changes))?;
    anyhow::ensure!(batch.batch().encode().len() >= Batch::MAX_ENCODED_BYTES as usize * 99 / 100);
    Ok(batch)
}
