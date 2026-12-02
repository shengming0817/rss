//! Observe SQLx calls and auto_explain's notices while polling the actual recovery.
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    fmt::Debug,
    future::Future,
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
struct Notice(String);
impl Visit for Notice {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.0);
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn Debug) {}
}
#[derive(Default)]
pub struct Observations {
    pub calls: usize,
    plans: Vec<String>,
}
impl Observations {
    pub fn page_blocks(&self) -> Result<u64> {
        fn commands(node: &Value) -> bool {
            node["Relation Name"] == "commands"
                || node["Plans"]
                    .as_array()
                    .is_some_and(|children| children.iter().any(commands))
        }
        let mut pages = Vec::new();
        for raw in &self.plans {
            let document: Value = serde_json::from_str(raw).context("invalid auto_explain JSON")?;
            let root = &document["Plan"];
            if commands(root) && root["Node Type"] == "Limit" {
                let hits = root["Shared Hit Blocks"]
                    .as_u64()
                    .context("missing shared hits")?;
                let reads = root["Shared Read Blocks"]
                    .as_u64()
                    .context("missing shared reads")?;
                pages.push(hits + reads);
            }
        }
        ensure!(
            pages.len() == 1,
            "expected one executed active-page plan, got {} from {} plans",
            pages.len(),
            self.plans.len()
        );
        Ok(pages[0])
    }
}
#[derive(Clone, Default)]
struct Queries(Arc<Mutex<Observations>>);
impl<S: Subscriber> Layer<S> for Queries {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        match event.metadata().target() {
            "sqlx::query" => self.0.lock().unwrap_or_else(|e| e.into_inner()).calls += 1,
            "sqlx::postgres::notice" => {
                let mut notice = Notice::default();
                event.record(&mut notice);
                if let Some((_, json)) = notice.0.split_once("plan:\n") {
                    self.0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .plans
                        .push(json.to_owned());
                }
            }
            _ => {}
        }
    }
}
pub async fn observe<F: Future>(operation: F) -> (F::Output, Observations) {
    let queries = Queries::default();
    let result = operation
        .with_subscriber(tracing_subscriber::registry().with(queries.clone()))
        .await;
    let observed = std::mem::take(&mut *queries.0.lock().unwrap_or_else(|e| e.into_inner()));
    (result, observed)
}
