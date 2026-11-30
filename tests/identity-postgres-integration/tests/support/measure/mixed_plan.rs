//! Collect complete auto_explain notices on the operation's own connection. Concurrent
//! PostgreSQL backends may interleave large multiline plans in container stderr.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "closed diagnostic fixture and checked PG plan encoding"
)]
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{
    Layer,
    layer::{Context, SubscriberExt},
};

#[derive(Default)]
struct Cost {
    directory: Option<Vec<Value>>,
    statements: u64,
    plans: u64,
    session_updates: u64,
    session_wal: u64,
    wire_rows: u64,
    json_bytes: u64,
    prepared_bytes: u64,
    prepare_us: u64,
    busy: u64,
    statements_before_admission: Vec<u64>,
    scans: BTreeMap<String, (u64, u64)>,
}
struct Observer(Arc<Mutex<Cost>>);

fn visit_node(node: &Value, cost: &mut Cost) {
    let count = |k: &str| node[k].as_u64().unwrap_or(0);
    if let Some(rel) = node["Relation Name"].as_str() {
        let loops = count("Actual Loops");
        let entry = cost
            .scans
            .entry(format!(
                "{rel}/{}",
                node["Node Type"].as_str().unwrap_or("?")
            ))
            .or_default();
        entry.0 += loops
            * (count("Actual Rows")
                + count("Rows Removed by Filter")
                + count("Rows Removed by Index Recheck"));
        entry.1 += loops;
        if rel == "sessions" && node["Operation"] == "Update" {
            if let Some(children) = node["Plans"].as_array() {
                cost.session_updates += children
                    .iter()
                    .map(|v| {
                        v["Actual Rows"].as_u64().unwrap_or(0)
                            * v["Actual Loops"].as_u64().unwrap_or(0)
                    })
                    .sum::<u64>();
            }
            cost.session_wal += count("WAL Bytes");
        }
    }
    if let Some(children) = node["Plans"].as_array() {
        for child in children {
            visit_node(child, cost);
        }
    }
}
struct Notice<'a>(&'a mut Cost);
impl Visit for Notice<'_> {
    fn record_u64(&mut self, field: &Field, v: u64) {
        match field.name() {
            "json_bytes" => {
                self.0.wire_rows += 1;
                self.0.json_bytes += v;
            }
            "prepared_bytes" => self.0.prepared_bytes += v,
            "prepare_us" => self.0.prepare_us += v,
            "busy" => self.0.busy += v,
            _ => {}
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message"
            && let Some((_, body)) = value.split_once(" plan:")
        {
            let plan: Value = serde_json::from_str(body.trim())
                .expect("PostgreSQL JSON plan in single wire notice");
            if let Some(raw) = &mut self.0.directory {
                let sql = plan["Query Text"].as_str().unwrap_or_default();
                if sql.starts_with("WITH earliest AS")
                    || sql.contains(" AS snapshot") && sql.contains("account_base AS")
                {
                    raw.push(plan.clone());
                }
            }
            self.0.plans += 1;
            visit_node(&plan["Plan"], self.0);
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}
impl<S: Subscriber> Layer<S> for Observer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        match event.metadata().target() {
            "sqlx::query" => self.0.lock().unwrap().statements += 1,
            "sqlx::postgres::notice" => event.record(&mut Notice(&mut self.0.lock().unwrap())),
            "mixed_cost::wire" => event.record(&mut Notice(&mut self.0.lock().unwrap())),
            "mixed_cost::prepare" => {
                let mut c = self.0.lock().unwrap();
                let n = c.statements;
                c.statements_before_admission.push(n);
                event.record(&mut Notice(&mut c));
            }
            _ => {}
        }
    }
}

#[allow(clippy::unwrap_used, reason = "synchronous diagnostic counters")]
pub(super) async fn measure<F: Future>(future: F) -> (F::Output, Value) {
    observe(future, false).await
}

pub(super) async fn directory<F: Future>(future: F) -> (F::Output, Value) {
    observe(future, true).await
}

async fn observe<F: Future>(future: F, directory: bool) -> (F::Output, Value) {
    let cost = Arc::new(Mutex::new(Cost {
        directory: directory.then(Vec::new),
        ..Cost::default()
    }));
    let listener = tracing_subscriber::registry().with(Observer(cost.clone()));
    let result = future.with_subscriber(listener).await;
    let cost = cost.lock().unwrap();
    let mut sample = json!({"statements":cost.statements,"plans":cost.plans,"table_rows_loops":cost.scans,
        "wire_rows":cost.wire_rows,"json_bytes":cost.json_bytes,"prepared_bytes":cost.prepared_bytes,"prepare_us":cost.prepare_us,"audit_busy":cost.busy,"statements_before_admission":cost.statements_before_admission,
        "session_updates":cost.session_updates,"session_update_wal":cost.session_wal});
    if let Some(raw) = &cost.directory {
        sample["directory_plans"] = json!(raw);
    }
    (result, sample)
}
