use anyhow::{Context, Result};
use futures::FutureExt;
use rss_examples::recovery::deadline;
use rss_transactional_messaging_recovery_s3::{Clock, S3ArchiveStore, Unverified};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use testkit::S3ArchiveFixture;

pub struct Wall;
impl Clock for Wall {
    #[allow(
        clippy::disallowed_methods,
        reason = "The test host supplies the S3 canary's wall clock."
    )]
    fn unix_seconds(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }
}
pub async fn store(s: &S3ArchiveFixture) -> Result<S3ArchiveStore> {
    Ok(
        Unverified::new(s.workload_client()?, s.archive_bucket().into())?
            .verify(&Wall, deadline()?)
            .await?,
    )
}
pub async fn run(
    seconds: u64,
    scenario: impl AsyncFnOnce(&S3ArchiveFixture) -> Result<()>,
) -> Result<()> {
    let network = testkit::bridge_network("archive-s3")
        .await
        .context("S3 bridge preparation")?;
    let prepare = testkit::s3_tls_archive(testkit::NetworkAttachment {
        network: network.name(),
        dns_name: "archive-s3",
    });
    let prepared = tokio::time::timeout(Duration::from_secs(180), prepare)
        .await
        .context("S3 startup timed out")
        .and_then(|r| r.context("S3 preparation"));
    let s = match prepared {
        Ok(s) => s,
        Err(e) => {
            return crate::fixture::combine(Err(e), network.remove().context("S3 bridge cleanup"));
        }
    };
    let result = std::panic::AssertUnwindSafe(tokio::time::timeout(
        Duration::from_secs(seconds),
        Box::pin(scenario(&s)),
    ))
    .catch_unwind()
    .await;
    let removed = tokio::time::timeout(Duration::from_secs(20), s.remove())
        .await
        .context("S3 removal timed out")
        .and_then(|r| r.context("S3 removal"));
    let cleanup = crate::fixture::combine(removed, network.remove().context("S3 bridge cleanup"));
    match result {
        Ok(work) => crate::fixture::combine(
            work.context("S3 scenario timed out")
                .and_then(|r| r.context("S3 scenario")),
            cleanup,
        ),
        Err(panic) => {
            if let Err(e) = cleanup {
                eprintln!("S3 cleanup after panic: {e:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}
