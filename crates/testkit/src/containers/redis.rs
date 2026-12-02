use anyhow::Context as _;
use std::time::Duration;
use tokio::sync::oneshot;

use testcontainers::core::{IntoContainerPort as _, WaitFor};
use testcontainers::{ContainerAsync, GenericImage};
pub(super) const REDIS_PORT: u16 = 6379;

use super::{
    PUBLISHED_PORT_MAX_ATTEMPTS, PUBLISHED_PORT_RETRY_BACKOFF_MS, Result,
    retry_published_port_resolution, runtime,
};

// ── redis ─────────────────────────────────────────────────────────────────-

/// Redis endpoint and teardown acknowledgment. The Docker handle stays on its owner thread.
pub struct RedisFixture {
    stop: oneshot::Sender<()>,
    removed: oneshot::Receiver<Result<()>>,
    url: String,
}

impl RedisFixture {
    /// Wait for physical removal after signalling the fixture owner.
    pub async fn remove(self) -> Result<()> {
        drop(self.stop);
        self.removed.await?
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

/// Start an isolated Redis server. Docker's synchronous destructor runs on the owner thread.
pub async fn managed_redis(prepare: Duration, cleanup: Duration) -> Result<RedisFixture> {
    let (ready, started) = oneshot::channel();
    let (stop, mut stopped) = oneshot::channel();
    let (done, removed) = oneshot::channel();
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("dedicated-redis".into())
        .spawn(move || {
            runtime.block_on(async move {
                let result = tokio::select! {
                    biased;
                    _ = &mut stopped => Ok(()),
                    server = start() => match server {
                        Ok((container,url)) => {
                            if ready.send(Ok(url)).is_ok() { let _ = stopped.await; }
                            container.rm().await.map_err(anyhow::Error::from)
                        }
                        Err(error) => { let _ = ready.send(Err(error)); Ok(()) }
                    },
                };
                let _ = done.send(result);
            })
        })?;
    let prepared = tokio::time::timeout(prepare, started)
        .await
        .context("Redis preparation deadline")
        .and_then(|r| r.context("Redis preparation worker exited"))
        .and_then(|r| r);
    match prepared {
        Ok(url) => Ok(RedisFixture { stop, removed, url }),
        Err(error) => {
            drop(stop);
            let cleanup = tokio::time::timeout(cleanup, removed)
                .await
                .context("Redis removal deadline")
                .and_then(|r| r.context("Redis removal worker exited"))
                .and_then(|r| r);
            Err(error.context(format!("Redis preparation failed; cleanup={cleanup:?}")))
        }
    }
}

async fn start() -> Result<(ContainerAsync<GenericImage>, String)> {
    for attempt in 1..=PUBLISHED_PORT_MAX_ATTEMPTS {
        let image = GenericImage::new("redis", "7.4-alpine")
            .with_exposed_port(REDIS_PORT.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"));
        let container = runtime::start(image).await?;
        let host = container.get_host().await?;
        match container.get_host_port_ipv4(REDIS_PORT).await {
            Ok(port) => {
                return Ok((container, format!("redis://{host}:{port}")));
            }
            Err(error) if retry_published_port_resolution(&error, attempt) => {
                drop(container);
                tokio::time::sleep(Duration::from_millis(PUBLISHED_PORT_RETRY_BACKOFF_MS)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("bounded Redis container port resolution loop must return")
}
