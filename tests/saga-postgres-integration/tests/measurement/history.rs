use crate::{core_fixture::*, pg, recipe::Recipe, support::*};
use anyhow::{Context, Result, ensure};
use rss_data_protection::Plaintext;
use rss_saga::*;
use serde::Deserialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tracing::{
    Event as TraceEvent, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{Layer, layer::Context as TraceContext, prelude::*};

#[derive(Deserialize)]
struct Load {
    history_entries: u32,
    steps: u32,
}
struct Opens(Arc<AtomicU64>);
impl SagaReceiptProtector for Opens {
    async fn seal(&self, p: &[u8], c: &ReceiptContext) -> Result<Ciphertext, Error> {
        Crypto.seal(p, c).await
    }
    async fn open(&self, p: &Ciphertext, c: &ReceiptContext) -> Result<Plaintext, Error> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Crypto.open(p, c).await
    }
}
#[derive(Default)]
struct Query {
    journal: bool,
    rows: u64,
}
impl Visit for Query {
    fn record_u64(&mut self, f: &Field, v: u64) {
        if f.name() == "rows_returned" {
            self.rows = v
        }
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        if f.name() == "db.statement" {
            self.journal = v.contains("FROM rss_saga.journal")
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}
struct Rows(Arc<AtomicU64>);
impl<S: Subscriber> Layer<S> for Rows {
    fn on_event(&self, event: &TraceEvent<'_>, _: TraceContext<'_, S>) {
        if event.metadata().target() == "sqlx::query" {
            let mut q = Query::default();
            event.record(&mut q);
            if q.journal {
                self.0.fetch_add(q.rows, Ordering::Relaxed);
            }
        }
    }
}
async fn seed(db: &pg::Database, s: Scope, d: &Definition, n: u32) -> Result<()> {
    let mut snapshot = Snapshot::empty(d.clone(), history_capacity()?, read_budget()?)?;
    for seq in 0..n {
        snapshot.replay(Event {
            seq: seq.into(),
            step: 0,
            attempt: seq / 2 + 1,
            kind: if seq % 2 == 0 {
                EventKind::ForwardIntent
            } else {
                EventKind::ForwardProbeNotApplied
            },
            receipt: None,
        })?;
    }
    let mut tx = db.admin.begin().await?;
    sqlx::query("INSERT INTO rss_saga.journal(tenant_id,saga_id,seq,step,attempt,kind,effect_key,encoded_bytes)
       SELECT $1::text::uuid,$2,q,0,q/2+1,CASE WHEN q%2=0 THEN 'ForwardIntent' ELSE 'ForwardProbeNotApplied' END,$3,256
       FROM generate_series(0,$4::bigint-1) q").bind(s.tenant().to_string()).bind(s.id()).bind(d.effect_key(s,0,Phase::Forward)?.as_bytes().as_slice()).bind(i64::from(n)).execute(&mut *tx).await?;
    sqlx::query("UPDATE rss_saga.instances SET revision=$2,history_encoded_bytes=$3,progress=$4->'progress' WHERE saga_id=$1")
        .bind(s.id()).bind(i64::from(n)).bind(i64::try_from(snapshot.head().encoded_bytes())?).bind(sqlx::types::Json(snapshot.head())).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
const NAMES: &str = "s01 s02 s03 s04 s05 s06 s07 s08 s09 s10 s11 s12 s13 s14 s15 s16 s17 s18 s19 s20 s21 s22 s23 s24 s25 s26 s27 s28 s29 s30 s31 s32";
#[tokio::test]
#[ignore = "explicit baseline, history size, step count and PG version"]
async fn history_work_per_completed_step() -> Result<()> {
    pg::prove_with_budget(Duration::from_secs(180), async |db| {
        let load = Recipe::<Load>::read(db).await?.load;
        ensure!(
            (2..=8000).contains(&load.history_entries)
                && load.history_entries % 2 == 0
                && (2..=32).contains(&load.steps),
            "unsupported workload"
        );
        for (fair, budget, peers) in [
            (false, load.steps, 1),
            (true, 1, 1),
            (true, load.steps, 1),
            (true, load.steps, 2),
        ] {
            observe(db, &load, fair, budget, peers).await?;
        }
        Ok(())
    })
    .await
}
async fn observe(
    db: &pg::Database,
    load: &Load,
    fair: bool,
    budget: u32,
    peers: u32,
) -> Result<()> {
    let run = Run::new();
    let c = run.control();
    let names: Vec<_> = NAMES.split_whitespace().take(load.steps as usize).collect();
    let d = definition(&names)?;
    let mut builder = DefinitionBuilder::new(d.clone())?;
    let effects = Arc::new(Effects::default());
    for name in names {
        builder = builder.step(Action {
            name,
            fail: false,
            effects: effects.clone(),
        })?;
    }
    let opens = Arc::new(AtomicU64::new(0));
    let rows = Arc::new(AtomicU64::new(0));
    let worker = Executor::new(
        store(db, &run).await?,
        protection_with(Opens(opens.clone()))?,
        Registry::builder().register(builder)?.finish(),
        read_budget()?,
    );
    let mut scopes = Vec::new();
    for _ in 0..peers {
        let s = scope()?;
        register(worker.store(), s, &d, &run).await?;
        seed(db, s, &d, load.history_entries).await?;
        scopes.push(s);
    }
    let advance = async {
        let mut progress = vec![0; scopes.len()];
        let mut pages = Vec::new();
        let mut cursor = None;
        while progress.iter().any(|&done| done < load.steps) {
            let reports = if fair {
                let page = worker
                    .run_once(
                        scopes[0].tenant(),
                        cursor,
                        SweepBudget::new(peers, budget)?,
                        &c,
                    )
                    .await?;
                if page.items.is_empty() {
                    ensure!(cursor.take().is_some(), "no runnable peer");
                    continue;
                }
                cursor = page.next_cursor;
                page.items
                    .into_iter()
                    .map(|item| Ok((item.scope, item.result?)))
                    .collect::<Result<Vec<_>>>()?
            } else {
                vec![(scopes[0], worker.run(scopes[0], budget, &c).await?)]
            };
            let mut advances = 0;
            for (scope, report) in reports {
                let index = scopes
                    .iter()
                    .position(|s| *s == scope)
                    .context("unexpected runnable peer")?;
                ensure!(report.advances > 0);
                advances += report.advances;
                progress[index] += report.advances;
                ensure!(progress[index] <= load.steps);
                if progress[index] == load.steps {
                    ensure!(
                        report.head().status() == Status::Succeeded
                            && report.head().revision()
                                == u64::from(load.history_entries + 2 * load.steps)
                    );
                }
            }
            ensure!(advances <= budget);
            if pages.is_empty() && peers == 2 {
                ensure!(
                    progress.iter().all(|&n| n > 0),
                    "first fair page left a peer waiting: {progress:?}"
                );
            }
            pages.push(progress.clone());
        }
        anyhow::Ok(pages)
    };
    let pages = advance
        .with_subscriber(tracing_subscriber::registry().with(Rows(rows.clone())))
        .await?;
    let completed = peers * load.steps;
    let rows = rows.load(Ordering::Relaxed);
    let opens = opens.load(Ordering::Relaxed);
    ensure!(
        rows >= u64::from(load.history_entries),
        "missing journal row observations"
    );
    println!(
        "{}",
        serde_json::json!({"fair":fair,"budget":budget,"peers":peers,"progress_per_page":pages,"completed_steps":completed,"journal_rows":rows,"receipt_opens":opens})
    );
    Ok(())
}
