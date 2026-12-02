use super::{pg, support::*};
use anyhow::{Context as _, ensure};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tracing::{Event as TraceEvent, Subscriber, instrument::WithSubscriber};
use tracing_subscriber::{Layer, layer::Context as TraceContext, prelude::*};

struct Statements(Arc<AtomicU64>);
impl<S: Subscriber> Layer<S> for Statements {
    fn on_event(&self, e: &TraceEvent<'_>, _: TraceContext<'_, S>) {
        if e.metadata().target() == "sqlx::query" {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}
struct Sample {
    transactions: i64,
    management: u64,
    elapsed: std::time::Duration,
}
async fn sample(
    db: &pg::Database,
    f: &Fixture,
    generation: &str,
    events: &[Event],
    page: Option<usize>,
) -> anyhow::Result<Sample> {
    let scope = ProjectionScope::new(f.scope.source().clone(), "model", generation)?;
    let c = f.control();
    f.store
        .initialize(
            &scope,
            &DEFINITION,
            GenerationStart::beginning(),
            ReplayBound::Live,
            &c,
        )
        .await?;
    let worker = f
        .store
        .projection(f.store.takeover(&scope, &DEFINITION, &c).await?, Write)?;
    sqlx::query("TRUNCATE public.business_changes")
        .execute(&db.admin)
        .await?;
    let total = Arc::new(AtomicU64::default());
    let subscriber = tracing_subscriber::registry().with(Statements(total.clone()));
    let started = f.now();
    async {
        let mut prior = None;
        if let Some(n) = page {
            for chunk in events.chunks(n) {
                let outcomes = worker.execute_batch(prior, chunk.to_vec(), &c).await?;
                ensure!(
                    outcomes.len() == chunk.len()
                        && outcomes.iter().all(|o| *o == ApplyOutcome::Applied),
                    "page was not applied"
                );
                prior = chunk.last().map(Event::position);
            }
        } else {
            for event in events {
                ensure!(worker.execute(prior, event, &c).await? == ApplyOutcome::Applied);
                prior = Some(event.position());
            }
        }
        anyhow::Ok(())
    }
    .with_subscriber(subscriber)
    .await?;
    let elapsed = f.now() - started;
    let (transactions, ids): (i64, Vec<String>) = sqlx::query_as(
        "SELECT count(DISTINCT xmin::text),array_agg(id ORDER BY id) FROM public.business_changes",
    )
    .fetch_one(&db.admin)
    .await?;
    let expected: Vec<_> = events.iter().map(Event::id).collect();
    assert_eq!(ids, expected);
    let receipts: Vec<String> = sqlx::query_scalar(
        "SELECT event_id FROM rss_projection.receipts WHERE generation=$1 ORDER BY event_id",
    )
    .bind(generation)
    .fetch_all(&db.admin)
    .await?;
    assert_eq!(receipts, expected);
    assert_eq!(
        worker.checkpoint(&c).await?.position,
        events.last().map(Event::position)
    );
    // Write executes exactly one application INSERT per accepted row. Everything else
    // logged on this scoped SQLx future is provider transaction or projection work.
    let management = total
        .load(Ordering::Relaxed)
        .checked_sub(events.len() as u64)
        .context("missing SQLx statement observations")?;
    ensure!(management > 0, "instrumentation did not see management SQL");
    Ok(Sample {
        transactions,
        management,
        elapsed,
    })
}
fn events(f: &Fixture, n: usize) -> anyhow::Result<Vec<Event>> {
    (0..n)
        .map(|i| f.event(i as u64, &format!("fact-{i:05}")))
        .collect()
}
pub mod scale {
    use super::*;
    #[tokio::test]
    async fn management_work_tracks_pages_while_business_results_match() -> anyhow::Result<()> {
        prove(async |db, f| {
            let rows = events(f, 16)?;
            let single = sample(db, f, "single", &rows, None).await?;
            let small = sample(db, f, "four", &rows, Some(4)).await?;
            let large = sample(db, f, "sixteen", &rows, Some(16)).await?;
            let short = sample(db, f, "short", &rows[..2], Some(2)).await?;
            assert_eq!(
                (
                    single.transactions,
                    small.transactions,
                    large.transactions,
                    short.transactions
                ),
                (16, 4, 1, 1)
            );
            ensure!(
                large.management < small.management && small.management < single.management,
                "management cost did not decrease with larger pages"
            );
            ensure!(
                large.management < 2 * short.management,
                "one page grew from {} to {} management statements for eight times the rows",
                short.management,
                large.management
            );
            Ok(())
        })
        .await
    }
}
pub mod comparison {
    use super::*;
    #[tokio::test]
    #[ignore = "explicit revision, workload and PostgreSQL configuration"]
    async fn compare_single_and_batched_settlement() -> anyhow::Result<()> {
        prove(measure).await
    }
    async fn measure(db: &crate::pg::Database, f: &Fixture) -> anyhow::Result<()> {
        let config: serde_json::Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
        let baseline = config["baseline"]
            .as_str()
            .context("missing comparison SHA")?;
        ensure!(
            baseline.len() == 40 && baseline.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid baseline SHA"
        );
        let n = config["load"]["events"]
            .as_u64()
            .filter(|n| (2..=512).contains(n))
            .context("expected 2..512 events")? as usize;
        let page = config["load"]["page"]
            .as_u64()
            .filter(|p| (2..=n as u64).contains(p))
            .context("page must fit workload")? as usize;
        let version: i32 =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
                .fetch_one(&db.admin)
                .await?;
        ensure!(
            config["configuration"]["pg_version_num"] == version
                && config["configuration"]["pool_connections"]
                    == db.writer.options().get_max_connections(),
            "measurement does not match PostgreSQL or pool configuration"
        );
        let rows = events(f, n)?;
        for (mode, size) in [("single", None), ("batch", Some(page))] {
            let result = sample(db, f, mode, &rows, size).await?;
            println!(
                "{}",
                serde_json::json!({"mode":mode,"parameters":config,"completed":n,"transactions":result.transactions,
                    "management_sql":result.management,"elapsed_us":result.elapsed.as_micros(),"events_per_second":n as f64/result.elapsed.as_secs_f64()})
            );
        }
        Ok(())
    }
}
