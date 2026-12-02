use anyhow::Context;
use testcontainers::core::IntoContainerPort as _;
use testcontainers::runners::AsyncRunner as _;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, Image, ImageExt as _};
use tokio::io::AsyncBufReadExt as _;

use super::{
    NetworkAttachment, PUBLISHED_PORT_MAX_ATTEMPTS, PUBLISHED_PORT_RETRY_BACKOFF_MS, Result,
    attach_network, copied_tls_image, runtime, validate_network_attachment, wait_published_port,
};

const PG_PORT: u16 = 5432;
const PG_DB: &str = "rss_test";
const PG_USER: &str = "postgres";
const PG_PASSWORD: &str = "postgres";

/// PostgreSQL fixture 连接参数，供消费者显式构造其 provider 配置。
/// password 字段 Debug 输出脱敏（输出 `<redacted>`），防日志泄露凭证。
#[derive(Clone)]
pub struct PgConnParams {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for PgConnParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConnParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Hermetic PostgreSQL TLS fixture. Only host-side coordinates and trust material are exposed.
pub struct PgTlsFixture {
    pub(super) _container: Box<ContainerAsync<GenericImage>>,
    pub(super) params: PgConnParams,
    pub(super) ca_pem: String,
    pub(super) wrong_ca_pem: String,
}

impl PgTlsFixture {
    pub fn params(&self) -> &PgConnParams {
        &self.params
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn wrong_ca_pem(&self) -> &str {
        &self.wrong_ca_pem
    }
}

/// Starts PostgreSQL 17 with TLS required for every TCP client.
#[derive(Clone, Copy)]
pub enum PgTlsServerIdentity {
    /// SANs match fixture loopback and bridge addresses.
    MatchingHost,
    /// The certificate is trusted but its SANs match none of the fixture addresses.
    UnmatchedHost,
}

/// Starts PostgreSQL 17 with TLS required and an explicit test server-identity posture.
pub async fn postgres_tls(
    attachment: NetworkAttachment<'_>,
    identity: PgTlsServerIdentity,
) -> Result<PgTlsFixture> {
    postgres_image(
        attachment,
        identity,
        GenericImage::new(
            "postgres",
            "17.6@sha256:00bc86618629af00d2937fdc5a5d63db3ff8450acf52f0636ec813c7f4902929",
        ),
    )
    .await
}
/// Fixed TimescaleDB 2.30.2 / PG17 provider fixture, with the same TLS boundary.
pub async fn timescaledb_tls(
    attachment: NetworkAttachment<'_>,
    identity: PgTlsServerIdentity,
) -> Result<PgTlsFixture> {
    postgres_image(
        attachment,
        identity,
        GenericImage::new(
            "timescale/timescaledb",
            "2.30.2-pg17@sha256:b346edcdb51a1fd6020e3965e0bd1c9f3406fa6d5fbce1e28f4852587ef934e2",
        ),
    )
    .await
}
async fn postgres_image(
    attachment: NetworkAttachment<'_>,
    identity: PgTlsServerIdentity,
    image: GenericImage,
) -> Result<PgTlsFixture> {
    let material = super::tls::tls_material_for_host(
        attachment.dns_name,
        matches!(identity, PgTlsServerIdentity::MatchingHost),
    )?;
    let startup = b"#!/bin/sh\nset -eu\nchown postgres:postgres /rss-tls/server-key.pem\nchmod 600 /rss-tls/server-key.pem\nexec /usr/local/bin/docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/rss-tls/server.pem -c ssl_key_file=/rss-tls/server-key.pem -c ssl_min_protocol_version=TLSv1.2\n";
    let require_tls = b"#!/bin/sh\nset -eu\nsed -i -E 's/^host([[:space:]])/hostssl\\1/' \"$PGDATA/pg_hba.conf\"\n";
    let image = image.with_exposed_port(PG_PORT.tcp());
    validate_network_attachment(attachment)?;
    let provider = image.name().to_owned();
    let request = copied_tls_image(image, &material)
        .with_env_var("POSTGRES_DB", PG_DB)
        .with_env_var("POSTGRES_USER", PG_USER)
        .with_env_var("POSTGRES_PASSWORD", PG_PASSWORD)
        .with_copy_to(
            CopyTargetOptions::new("/rss-tls/start-postgres.sh").with_mode(0o755),
            startup.to_vec(),
        )
        .with_copy_to(
            CopyTargetOptions::new("/docker-entrypoint-initdb.d/00-require-tls.sh")
                .with_mode(0o755),
            require_tls.to_vec(),
        )
        .with_cmd(["/rss-tls/start-postgres.sh"]);
    let mut preparation = DuringSetup::new();
    runtime::start_with(request, async |request| {
        let container = preparation
            .resource
            .insert(create_container(request).await?);
        wait_for_postgres(container).await
    })
    .await?;
    let container = preparation
        .resource
        .as_ref()
        .context("missing prepared PostgreSQL container")?;
    attach_network(&provider, container.id(), attachment).await?;
    let host = container.get_host().await?.to_string();
    // Query this same final server; on failure retain state before ordinary cleanup.
    let port = wait_published_port(
        container,
        PG_PORT,
        PUBLISHED_PORT_MAX_ATTEMPTS,
        PUBLISHED_PORT_RETRY_BACKOFF_MS,
    )
    .await?;
    Ok(PgTlsFixture {
        _container: Box::new(
            preparation
                .resource
                .take()
                .context("missing prepared PostgreSQL container")?,
        ),
        params: PgConnParams {
            host,
            port,
            database: PG_DB.to_owned(),
            username: PG_USER.to_owned(),
            password: PG_PASSWORD.to_owned(),
        },
        ca_pem: material.ca_pem,
        wrong_ca_pem: material.wrong_ca_pem,
    })
}

// The upstream runner can synchronously destroy an internal guard while inspecting the
// new container. Poll and cancel it off the caller's runtime thread. On cancellation the
// worker drops its future and any unsent result, with the launcher as the final owner.
async fn create_container(
    request: testcontainers::ContainerRequest<GenericImage>,
) -> Result<ContainerAsync<GenericImage>> {
    let runtime = tokio::runtime::Handle::current();
    let (send, receive) = tokio::sync::oneshot::channel();
    let (_cancel_on_drop, cancelled) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new()
        .name("postgres-create".into())
        .spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    biased;
                    _=cancelled=>{}
                    result=request.start()=>{let _=send.send(result);}
                }
            })
        })?;
    Ok(receive.await.context("PostgreSQL create worker exited")??)
}

// Both messages are emitted by the pinned images: initialization writes to stdout,
// and the final TCP server writes to stderr. Observe EOF as a preparation failure.
async fn wait_for_postgres(container: &ContainerAsync<GenericImage>) -> Result<()> {
    async fn ready(stream: impl tokio::io::AsyncBufRead + Unpin) -> Result<()> {
        let mut lines = stream.lines();
        while let Some(line) = lines.next_line().await? {
            if line.contains("database system is ready to accept connections") {
                return Ok(());
            }
        }
        anyhow::bail!("PostgreSQL exited before readiness");
    }
    tokio::try_join!(ready(container.stderr(true)), ready(container.stdout(true)))?;
    Ok(())
}

// Before publication, a failed or cancelled preparation must return its own error
// even when testcontainers synchronously waits for Docker during Drop.
struct DuringSetup<T: Send + 'static> {
    runtime: tokio::runtime::Handle,
    resource: Option<T>,
}
impl<T: Send + 'static> DuringSetup<T> {
    fn new() -> Self {
        Self {
            runtime: tokio::runtime::Handle::current(),
            resource: None,
        }
    }
}
impl<T: Send + 'static> Drop for DuringSetup<T> {
    fn drop(&mut self) {
        if let Some(resource) = self.resource.take() {
            let runtime = self.runtime.clone();
            std::thread::spawn(move || {
                let _entered = runtime.enter();
                drop(resource);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::oneshot;

    struct SlowRemoval {
        release: std::sync::mpsc::Receiver<()>,
        finished: Option<oneshot::Sender<()>>,
    }
    impl Drop for SlowRemoval {
        fn drop(&mut self) {
            let _ = self.release.recv_timeout(Duration::from_secs(5));
            if let Some(finished) = self.finished.take() {
                let _ = finished.send(());
            }
        }
    }
    #[tokio::test]
    async fn preparation_failure_and_cancellation_return_before_removal_finishes() -> Result<()> {
        for cancel in [false, true] {
            let (release, held) = std::sync::mpsc::channel();
            let (finished, mut done) = oneshot::channel();
            let failure = async {
                let mut container = DuringSetup::new();
                container.resource = Some(SlowRemoval {
                    release: held,
                    finished: Some(finished),
                });
                if cancel {
                    std::future::pending::<()>().await;
                }
                anyhow::bail!("port preparation failed");
            };
            let result: Result<()> = tokio::time::timeout(Duration::from_millis(100), failure)
                .await
                .context("preparation expired")
                .and_then(|inner| inner);
            let error = result
                .err()
                .context("invalid preparation unexpectedly succeeded")?;
            assert_eq!(
                error.to_string(),
                if cancel {
                    "preparation expired"
                } else {
                    "port preparation failed"
                }
            );
            assert!(matches!(
                done.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            release.send(())?;
            tokio::time::timeout(Duration::from_secs(2), done).await??;
        }
        Ok(())
    }
}
