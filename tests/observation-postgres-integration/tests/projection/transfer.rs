use super::*;
use anyhow::{Context, ensure};
use futures::future::try_join_all;
use rss_projection::Source;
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
pub async fn seed(db: &pg::Database, shape: &str) -> anyhow::Result<u64> {
    let store = store(db).await?;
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
    pub rss: [Option<u64>; 3],
    pub elapsed: Duration,
}
impl Sample {
    pub fn json(&self) -> Value {
        json!({"source_wire_bytes":self.source_bytes,"resolver_wire_bytes":self.resolve_bytes,"logical_body_bytes":self.logical,"rss_kib_before_held_released":self.rss,"elapsed_us":self.elapsed.as_micros()})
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
    let pg = rss_projection_postgres::PgStore::new(db.writer.clone(), &c).await?;
    let initial = rss(measure).await?;
    let before = transmitted(id).await?;
    let start = TestClock.now();
    let (loaded, held, logical, elapsed) = match mode {
        "reference" => {
            let items = try_join_all((0..pages).map(|_| async {
                anyhow::Ok(events(src.read(src.scope(), None, page(2)?, &c).await?)?)
            }))
            .await?;
            let read_time = TestClock.now() - start;
            let loaded = transmitted(id).await?;
            let held = rss(measure).await?;
            let resolve_start = TestClock.now();
            let bytes = reference_bytes(&src, &items, &c).await?;
            (
                loaded,
                held,
                bytes,
                read_time + (TestClock.now() - resolve_start),
            )
        }
        "local" => {
            let src = Arc::new(src.into_local());
            let items = try_join_all((0..pages).map(|_| async {
                anyhow::Ok(events(src.read(src.scope(), None, page(2)?, &c).await?)?)
            }))
            .await?;
            let read_time = TestClock.now() - start;
            let loaded = transmitted(id).await?;
            let held = rss(measure).await?;
            let resolve_start = TestClock.now();
            let bytes = local_bytes(&src, &pg, &items, &c).await?;
            (
                loaded,
                held,
                bytes,
                read_time + (TestClock.now() - resolve_start),
            )
        }
        _ => anyhow::bail!("unsupported resolution mode"),
    };
    let after = transmitted(id).await?;
    Ok(Sample {
        source_bytes: loaded.checked_sub(before).context("server counter reset")?,
        resolve_bytes: after.checked_sub(loaded).context("server counter reset")?,
        logical,
        rss: [initial, held, rss(measure).await?],
        elapsed,
    })
}

async fn reference_bytes(
    src: &rss_observation_postgres::PgSource<TestClock>,
    items: &[Vec<rss_projection::Event>],
    c: &rss_projection::Control<'_, Budget>,
) -> anyhow::Result<u64> {
    let mut bytes = 0;
    for item in items.iter().flatten() {
        bytes += src.resolve(item, c).await?.record().batch().encode().len() as u64;
    }
    Ok(bytes)
}

async fn local_bytes(
    src: &Arc<rss_observation_postgres::PgSource<TestClock, rss_observation_postgres::LocalPages>>,
    pg: &rss_projection_postgres::PgStore,
    items: &[Vec<rss_projection::EventWith<rss_observation_postgres::VerifiedObservation>>],
    c: &rss_projection::Control<'_, Budget>,
) -> anyhow::Result<u64> {
    let mut bytes = 0;
    for item in items.iter().flatten() {
        let item = item.clone();
        let resolve = src.clone();
        let record = pg
            .local_tx(src.scope(), c, move |tx| {
                Box::pin(async move { Ok(resolve.resolve_in_transaction(tx, &item).await) })
            })
            .await??;
        bytes += record.record().batch().encode().len() as u64;
    }
    Ok(bytes)
}
