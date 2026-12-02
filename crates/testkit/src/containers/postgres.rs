use testcontainers::core::IntoContainerPort as _;
use testcontainers::runners::AsyncRunner as _;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, Image as _, ImageExt as _};
use tokio::io::AsyncBufReadExt as _;

use super::{
    NetworkAttachment, PUBLISHED_PORT_MAX_ATTEMPTS, PUBLISHED_PORT_RETRY_BACKOFF_MS, Result,
    copied_tls_image, wait_published_port,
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
    pub async fn remove(self) -> Result<()> {
        Ok(self._container.rm().await?)
    }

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
    postgres_image(attachment, identity, server_image()).await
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
fn server_image() -> GenericImage {
    GenericImage::new(
        "postgres",
        "17.6@sha256:00bc86618629af00d2937fdc5a5d63db3ff8450acf52f0636ec813c7f4902929",
    )
}
async fn postgres_image(
    attachment: NetworkAttachment<'_>,
    identity: PgTlsServerIdentity,
    image: GenericImage,
) -> Result<PgTlsFixture> {
    let mut owned = None;
    let (params, ca_pem, wrong_ca_pem) =
        prepare_image(&mut owned, attachment, identity, image).await?;
    Ok(PgTlsFixture {
        _container: owned
            .ok_or_else(|| anyhow::anyhow!("PostgreSQL handle missing after preparation"))?,
        params,
        ca_pem,
        wrong_ca_pem,
    })
}
async fn prepare_image(
    owned: &mut Option<Box<ContainerAsync<GenericImage>>>,
    attachment: NetworkAttachment<'_>,
    identity: PgTlsServerIdentity,
    image: GenericImage,
) -> Result<(PgConnParams, String, String)> {
    let material = super::tls::tls_material_for_host(
        attachment.dns_name,
        matches!(identity, PgTlsServerIdentity::MatchingHost),
    )?;
    let startup = b"#!/bin/sh\nset -eu\nchown postgres:postgres /rss-tls/server-key.pem\nchmod 600 /rss-tls/server-key.pem\nexec /usr/local/bin/docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/rss-tls/server.pem -c ssl_key_file=/rss-tls/server-key.pem -c ssl_min_protocol_version=TLSv1.2\n";
    let require_tls = b"#!/bin/sh\nset -eu\nsed -i -E 's/^host([[:space:]])/hostssl\\1/' \"$PGDATA/pg_hba.conf\"\n";
    let image = image.with_exposed_port(PG_PORT.tcp());
    super::validate_network_attachment(attachment)?;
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
    super::runtime::start_with(request, async |request| {
        let container = owned.insert(Box::new(request.start().await?));
        // The temporary server and the final TCP server report on different streams.
        tokio::try_join!(
            ready_message(container.stdout(true)),
            ready_message(container.stderr(true))
        )?;
        Ok(())
    })
    .await?;
    let container = owned
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("PostgreSQL handle missing after readiness"))?;
    super::attach(container, attachment, &provider).await?;
    let host = container.get_host().await?.to_string();
    // Query this same final server; on failure retain state before ordinary cleanup.
    let port = wait_published_port(
        container,
        PG_PORT,
        PUBLISHED_PORT_MAX_ATTEMPTS,
        PUBLISHED_PORT_RETRY_BACKOFF_MS,
    )
    .await?;
    Ok((
        PgConnParams {
            host,
            port,
            database: PG_DB.to_owned(),
            username: PG_USER.to_owned(),
            password: PG_PASSWORD.to_owned(),
        },
        material.ca_pem,
        material.wrong_ca_pem,
    ))
}

async fn ready_message(stream: impl tokio::io::AsyncBufRead + Unpin) -> Result<()> {
    let mut lines = stream.lines();
    while let Some(line) = lines.next_line().await? {
        if line.contains("database system is ready to accept connections") {
            return Ok(());
        }
    }
    anyhow::bail!("PostgreSQL exited before readiness");
}

/// Connection material for one exclusive server. Its worker owns all Docker handles,
/// including partially prepared resources. Dropping the client requests cleanup.
pub struct DedicatedPg {
    params: PgConnParams,
    ca_pem: String,
    stop: tokio::sync::oneshot::Sender<()>,
    cleanup: tokio::sync::oneshot::Receiver<Result<()>>,
}
impl DedicatedPg {
    pub fn params(&self) -> &PgConnParams {
        &self.params
    }
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }
    pub async fn remove(self) -> Result<()> {
        drop(self.stop);
        self.cleanup.await?
    }
}

/// Start an isolated PG17 and bridge. Preparation and cleanup have independent bounds.
/// A slow testcontainers destructor stays on the worker. The launcher retains its label sweep.
pub async fn dedicated_postgres_tls(
    prefix: &'static str,
    dns_name: &'static str,
    end: tokio::time::Instant,
    cleanup_budget: std::time::Duration,
) -> Result<DedicatedPg> {
    use anyhow::Context;
    use tokio::sync::oneshot;
    let (ready, started) = oneshot::channel();
    let (stop, mut stopped) = oneshot::channel();
    let (done, cleanup) = oneshot::channel();
    let handle = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("dedicated-pg".into())
        .spawn(move || {
            handle.block_on(async move {
                let mut network = None;
                let mut owned = None;
                let prepare = async {
                    let bridge = network.insert(super::bridge_network(prefix).await?);
                    let (params, ca, _) = prepare_image(
                        &mut owned,
                        NetworkAttachment {
                            network: bridge.name(),
                            dns_name,
                        },
                        PgTlsServerIdentity::MatchingHost,
                        server_image(),
                    )
                    .await?;
                    anyhow::Ok((params, ca))
                };
                tokio::select! {
                    biased;
                    _=&mut stopped=>{},
                    result=prepare=>{
                        let success=result.is_ok();
                        if ready.send(result).is_ok() && success {let _=stopped.await;}
                    }
                }
                let container = match owned {
                    Some(c) => c.rm().await.map_err(anyhow::Error::from),
                    None => Ok(()),
                };
                let bridge = network.map(super::BridgeNetwork::remove).transpose();
                let result = if container.is_ok() && bridge.is_ok() {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "PG fixture removal: container={container:?}, bridge={bridge:?}"
                    ))
                };
                let _ = done.send(result);
            })
        })?;
    let prepared = tokio::time::timeout_at(end, started)
        .await
        .context("PostgreSQL preparation timed out")
        .and_then(|r| r.context("PostgreSQL preparation worker exited"))
        .and_then(|r| r);
    match prepared {
        Ok((params, ca_pem)) => Ok(DedicatedPg {
            params,
            ca_pem,
            stop,
            cleanup,
        }),
        Err(primary) => {
            drop(stop);
            let removed = tokio::time::timeout(cleanup_budget, cleanup)
                .await
                .context("cleanup timed out")
                .and_then(|r| r.context("cleanup worker exited"))
                .and_then(|r| r);
            match removed {
                Ok(()) => {
                    Err(primary
                        .context("PostgreSQL preparation failed; physical cleanup succeeded"))
                }
                Err(error) => Err(primary.context(format!(
                    "PostgreSQL preparation failed; physical cleanup: {error:#}"
                ))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn readiness_requires_a_server_message_before_log_eof() -> Result<()> {
        ready_message(&b"LOG: database system is ready to accept connections\n"[..]).await?;
        let error = ready_message(&b"initialization ended\n"[..])
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("EOF accepted as readiness"))?;
        assert_eq!(error.to_string(), "PostgreSQL exited before readiness");
        Ok(())
    }
}
