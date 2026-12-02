//! One-shot barriers on requests to this test's loopback ClickHouse fixture.
use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use std::sync::Arc;
use tokio::{
    net::TcpListener,
    sync::{Mutex, oneshot},
};
type Http = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

#[derive(Clone, Copy, PartialEq)]
pub enum Point {
    RawInsert,
    SummaryInsert,
    Page,
}
pub enum Stage {
    Before,
    After,
    LoseAck,
}
struct Barrier {
    point: Point,
    stage: Stage,
    arrived: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
    finished: oneshot::Sender<bool>,
}
pub struct Gate {
    arrived: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    finished: oneshot::Receiver<bool>,
}
impl Gate {
    pub async fn wait(&mut self) -> anyhow::Result<()> {
        tokio::time::timeout(Duration::from_secs(15), &mut self.arrived).await??;
        Ok(())
    }
    pub fn release(self) -> oneshot::Receiver<bool> {
        let _ = self.release.send(());
        self.finished
    }
}
struct State {
    upstream: String,
    http: Http,
    barrier: Mutex<Option<Barrier>>,
}
pub struct Relay {
    pub endpoint: String,
    pub ca: String,
    state: Arc<State>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Relay {
    pub async fn new(ch: &testkit::ClickHouseFixture) -> anyhow::Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let ca = cert.cert.pem();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ch.ca_pem().as_bytes()) {
            roots.add(cert?)?;
        }
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        let http =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(connector);
        let state = Arc::new(State {
            upstream: ch.endpoint().into(),
            http,
            barrier: Mutex::new(None),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("https://localhost:{}", listener.local_addr()?.port());
        let shared = state.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted=listener.accept()=>{
                        let Ok((socket,_))=accepted else {break;};
                        let state=shared.clone();
                        let acceptor=acceptor.clone();
                        connections.spawn(async move {
                            let tls=acceptor.accept(socket).await?;
                            hyper::server::conn::http1::Builder::new()
                                .serve_connection(hyper_util::rt::TokioIo::new(tls),
                                        hyper::service::service_fn(move |r|serve(state.clone(),r))).await?;
                            anyhow::Ok(())
                        });
                    }
                    Some(_)=connections.join_next(),if !connections.is_empty()=>{}
                }
            }
        });
        Ok(Self {
            endpoint,
            ca,
            state,
            task,
        })
    }
    pub async fn gate(&self, point: Point, stage: Stage) -> Gate {
        let (arrived, seen) = oneshot::channel();
        let (release, go) = oneshot::channel();
        let (finished, result) = oneshot::channel();
        assert!(
            self.state
                .barrier
                .lock()
                .await
                .replace(Barrier {
                    point,
                    stage,
                    arrived,
                    release: go,
                    finished
                })
                .is_none()
        );
        Gate {
            arrived: seen,
            release,
            finished: result,
        }
    }
    pub async fn store(&self, pool: PgPool, caps: Limits) -> anyhow::Result<OwnedStore> {
        open(&self.endpoint, &self.ca, pool, caps).await
    }
}
async fn serve(
    state: Arc<State>,
    request: Request<Incoming>,
) -> anyhow::Result<Response<Full<Bytes>>> {
    let (parts, body) = request.into_parts();
    let data = Limited::new(body, 8 << 20)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("request budget"))?
        .to_bytes();
    let query = url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "query")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let body_sql = String::from_utf8_lossy(&data);
    let point = [
        (Point::RawInsert, "INSERT INTO rss_ts_ch.raw"),
        (Point::SummaryInsert, "INSERT INTO rss_ts_ch.summaries"),
        (Point::Page, "FROM rss_ts_ch.raw FINAL"),
        (Point::Page, "FROM rss_ts_ch.summaries FINAL"),
    ]
    .into_iter()
    .find(|(_, s)| body_sql.contains(s) || query.contains(s))
    .map(|(p, _)| p);
    let barrier = state
        .barrier
        .lock()
        .await
        .take_if(|b| Some(b.point) == point);
    let forward = async move {
        let target = format!(
            "{}{}",
            state.upstream,
            parts.uri.path_and_query().map_or("/", |p| p.as_str())
        );
        let mut outgoing = Request::post(target).body(Full::new(data))?;
        *outgoing.headers_mut() = parts.headers;
        for h in [
            hyper::header::HOST,
            hyper::header::CONTENT_LENGTH,
            hyper::header::TRANSFER_ENCODING,
        ] {
            outgoing.headers_mut().remove(h);
        }
        let response = state.http.request(outgoing).await?;
        let (parts, body) = response.into_parts();
        let bytes = Limited::new(body, 8 << 20)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("response budget"))?
            .to_bytes();
        let mut response = Response::from_parts(parts, Full::new(bytes));
        response
            .headers_mut()
            .remove(hyper::header::TRANSFER_ENCODING);
        response.headers_mut().remove(hyper::header::CONTENT_LENGTH);
        anyhow::Ok(response)
    };
    let Some(b) = barrier else {
        return forward.await;
    };
    if matches!(b.stage, Stage::Before) {
        // The fixture owns one delayed delivery. The original operation has already
        // received a transport failure and can release its PG transaction.
        tokio::spawn(async move {
            let _ = b.arrived.send(());
            if matches!(
                tokio::time::timeout(Duration::from_secs(30), b.release).await,
                Ok(Ok(()))
            ) {
                let ok = forward.await.is_ok_and(|r| r.status().is_success());
                let _ = b.finished.send(ok);
            }
        });
        anyhow::bail!("fixture delivery pending registration");
    }
    let response = forward.await?;
    anyhow::ensure!(response.status().is_success(), "gated CH request failed");
    let _ = b.arrived.send(());
    b.release.await?;
    let _ = b.finished.send(true);
    if matches!(b.stage, Stage::LoseAck) {
        anyhow::bail!("discarded fixture INSERT acknowledgement");
    }
    Ok(response)
}
