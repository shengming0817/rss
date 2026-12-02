use super::*;
use anyhow::{Context, ensure};
use futures::future::try_join_all;
use rss_observation_postgres::{LocalPages, PgSource, VerifiedObservation};
use rss_projection::{Control, Event, EventWith, Source, SourceScope};
use rss_projection_postgres::{PgStore as ProjectionStore, PgTransaction};
use serde_json::{Value, json};
use tokio::process::Command;
pub async fn container(db: &pg::Database) -> anyhow::Result<String> {
    let filter = format!("network={}", db.network.name());
    let id = docker(&["ps", "-q", "--filter", &filter]).await?;
    ensure!(
        !id.is_empty() && id.lines().count() == 1,
        "expected one isolated PG server"
    );
    Ok(id)
}
async fn docker(args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new("docker")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        out.status.success(),
        "docker {args:?} exited with {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}
async fn transmitted(id: &str) -> anyhow::Result<u64> {
    Ok(
        docker(&["exec", id, "cat", "/sys/class/net/eth0/statistics/tx_bytes"])
            .await?
            .parse()?,
    )
}
async fn rss(measure: bool) -> anyhow::Result<Option<u64>> {
    if measure {
        return testkit::rss_probe::sample_rss_kib(std::future::pending()).await;
    }
    Ok(None)
}
pub async fn seed(pool: sqlx::PgPool, shape: &str) -> anyhow::Result<u64> {
    let store = PgStore::new(pool, TestClock, deadline()).await?;
    let s = scope(pg::TENANT, "transfer", "one")?;
    activate(&store, &s, None).await?;
    let rows = match shape {
        "small" => vec![snapshot(&s, "small", 0)?],
        "large" => vec![large_report(&s, "large", 0)?],
        "mixed" => vec![large_report(&s, "large", 0)?, snapshot(&s, "small", 1)?],
        _ => anyhow::bail!("unsupported report shape"),
    };
    let mut bytes = 0;
    for row in rows {
        bytes += row.batch().encode().len() as u64;
        store.receive(&row, deadline()).await?;
    }
    Ok(bytes)
}
pub struct Sample {
    pub source_bytes: u64,
    pub resolve_bytes: u64,
    pub logical: u64,
    pub transaction_bytes: u64,
    pub rss: [Option<u64>; 3],
    pub elapsed: Duration,
}
impl Sample {
    pub fn json(&self) -> Value {
        json!({"source_wire_bytes":self.source_bytes,"resolver_wire_bytes":self.resolve_bytes,"effect_transaction_wire_bytes":self.transaction_bytes,"logical_body_bytes":self.logical,"rss_kib_before_held_released":self.rss,"elapsed_us":self.elapsed.as_micros()})
    }
}
pub async fn sample(
    db: &pg::Database,
    id: &str,
    mode: &str,
    pages: usize,
    measure: bool,
) -> anyhow::Result<Sample> {
    let timer = Budget::default();
    let c = timer.control();
    let src = source(
        Arc::new(store(db).await?),
        pg::TENANT,
        Batch::MAX_ENCODED_BYTES,
    )?;
    let scope = src.scope().clone();
    let pg = ProjectionStore::new(db.writer.clone(), &c).await?;
    let initial = rss(measure).await?;
    let before = transmitted(id).await?;
    let start = TestClock.now();
    let pages = resident_pages(src, mode, pages, &c).await?;
    let read_time = TestClock.now() - start;
    let loaded = transmitted(id).await?;
    let held = rss(measure).await?;
    let mut logical = 0;
    let mut resolve_bytes = 0;
    let mut elapsed = read_time;
    for page in pages {
        let (bodies, bytes, duration) = resolve_page(&pg, &scope, &c, id.to_owned(), page).await?;
        logical += bodies;
        resolve_bytes += bytes;
        elapsed += duration;
    }
    let after = transmitted(id).await?;
    Ok(Sample {
        source_bytes: loaded.checked_sub(before).context("server counter reset")?,
        resolve_bytes,
        transaction_bytes: after
            .checked_sub(loaded)
            .and_then(|n| n.checked_sub(resolve_bytes))
            .context("server counter reset")?,
        logical,
        rss: [initial, held, rss(measure).await?],
        elapsed,
    })
}

// Both consumers resolve the same page inside one effect transaction.
enum ResidentPage {
    Reference(Arc<PgSource<TestClock>>, Vec<Event>),
    Local(
        Arc<PgSource<TestClock, LocalPages>>,
        Vec<EventWith<VerifiedObservation>>,
    ),
}

async fn resident_pages(
    src: PgSource<TestClock>,
    mode: &str,
    count: usize,
    c: &Control<'_, Budget>,
) -> anyhow::Result<Vec<ResidentPage>> {
    match mode {
        "reference" => {
            let src = Arc::new(src);
            try_join_all((0..count).map(|_| async {
                Ok(ResidentPage::Reference(
                    src.clone(),
                    events(src.read(src.scope(), None, page(2)?, c).await?)?,
                ))
            }))
            .await
        }
        "local" => {
            let src = Arc::new(src.into_local());
            try_join_all((0..count).map(|_| async {
                Ok(ResidentPage::Local(
                    src.clone(),
                    events(src.read(src.scope(), None, page(2)?, c).await?)?,
                ))
            }))
            .await
        }
        _ => anyhow::bail!("unsupported resolution mode {mode}"),
    }
}

async fn resolve_page(
    pg: &ProjectionStore,
    scope: &SourceScope,
    c: &Control<'_, Budget>,
    id: String,
    page: ResidentPage,
) -> anyhow::Result<(u64, u64, Duration)> {
    pg.local_tx(scope, c, move |tx| {
        Box::pin(async move {
            let work = async {
                let before = transmitted(&id).await?;
                let start = TestClock.now();
                let logical = page.resolve(tx).await?;
                let duration = TestClock.now() - start;
                let bytes = transmitted(&id)
                    .await?
                    .checked_sub(before)
                    .context("server counter reset")?;
                Ok((logical, bytes, duration))
            }
            .await;
            Ok(work)
        })
    })
    .await?
}

impl ResidentPage {
    async fn resolve(self, tx: &mut PgTransaction<'_>) -> anyhow::Result<u64> {
        let mut bytes = 0;
        match self {
            Self::Reference(src, events) => {
                let timer = Budget::default();
                let c = timer.control();
                for item in events {
                    bytes += src
                        .resolve(&item, &c)
                        .await?
                        .record()
                        .batch()
                        .encode()
                        .len() as u64;
                }
            }
            Self::Local(src, events) => {
                for item in events {
                    bytes += src
                        .resolve_in_transaction(tx, &item)
                        .await?
                        .record()
                        .batch()
                        .encode()
                        .len() as u64;
                }
            }
        }
        Ok(bytes)
    }
}
