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
    use std::sync::Arc;
    use tokio::sync::oneshot;
    let (ready, started) = oneshot::channel();
    let (release, mut released) = oneshot::channel::<()>();
    let (removed, removal) = oneshot::channel();
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("archive-s3".into())
        .spawn(move || {
            runtime.block_on(async {
                let mut bridge = None;
                let mut server = None;
                let prepare = async {
                    let network = bridge.insert(testkit::bridge_network("archive-s3").await?);
                    let fixture = testkit::s3_tls_archive(testkit::NetworkAttachment {
                        network: network.name(),
                        dns_name: "archive-s3",
                    })
                    .await?;
                    let owned = server.insert(Arc::new(fixture));
                    anyhow::Ok(owned.clone())
                };
                tokio::select! {
                    _ = &mut released => {}
                    result = prepare => {
                        let prepared = result.is_ok();
                        if ready.send(result).is_ok() && prepared { let _ = released.await; }
                    }
                }
                let container = match server {
                    Some(s) => match Arc::try_unwrap(s) {
                        Ok(s) => s.remove().await,
                        Err(_) => Err(anyhow::anyhow!("S3 fixture still borrowed during removal")),
                    },
                    None => Ok(()),
                };
                let network = bridge.map(|b| b.remove()).transpose().map(|_| ());
                let _ = removed.send(crate::fixture::combine(
                    container,
                    network.context("S3 bridge cleanup"),
                ));
            })
        })?;
    let prepared = tokio::time::timeout(Duration::from_secs(180), started)
        .await
        .context("S3 startup timed out")
        .and_then(|r| r.context("S3 startup worker exited"))
        .and_then(|r| r);
    let result = std::panic::AssertUnwindSafe(async {
        let s = prepared.context("S3 preparation")?;
        tokio::time::timeout(Duration::from_secs(seconds), Box::pin(scenario(&s)))
            .await
            .context("S3 scenario timed out")?
            .context("S3 scenario")
    })
    .catch_unwind()
    .await;
    drop(release);
    let cleanup = tokio::time::timeout(Duration::from_secs(20), removal)
        .await
        .context("S3 removal timed out")
        .and_then(|r| r.context("S3 removal worker exited"))
        .and_then(|r| r);
    match result {
        Ok(work) => crate::fixture::combine(work, cleanup),
        Err(panic) => {
            if let Err(e) = cleanup {
                eprintln!("S3 cleanup after panic: {e:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}
