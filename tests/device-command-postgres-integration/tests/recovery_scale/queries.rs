//! Capture only SQLx client calls made while polling the measured operation.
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
struct Statement {
    summary: String,
    sql: String,
}
impl Visit for Statement {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "db.statement" => value.clone_into(&mut self.sql),
            "summary" => value.clone_into(&mut self.summary),
            _ => {}
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn Debug) {}
}
#[derive(Clone, Default)]
struct Queries(Arc<Mutex<Vec<String>>>);
impl<S: Subscriber> Layer<S> for Queries {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() != "sqlx::query" {
            return;
        }
        let mut record = Statement::default();
        event.record(&mut record);
        let sql = if record.sql.is_empty() {
            record.summary
        } else {
            record.sql
        };
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(sql);
    }
}
pub async fn observe<F: Future>(operation: F) -> (F::Output, Vec<String>) {
    let queries = Queries::default();
    let result = operation
        .with_subscriber(tracing_subscriber::registry().with(queries.clone()))
        .await;
    let sql = std::mem::take(&mut *queries.0.lock().unwrap_or_else(|e| e.into_inner()));
    (result, sql)
}
