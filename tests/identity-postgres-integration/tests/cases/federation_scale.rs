//! Count completed SQLx statements on just the measured operation's future.
use crate::{
    providers::{ids, seed},
    support::*,
    upstream::*,
};
use anyhow::{Result, ensure};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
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
struct Sql {
    statements: AtomicUsize,
    scans: AtomicUsize,
    candidates: AtomicUsize,
    transactions: AtomicUsize,
    writes: AtomicUsize,
    pending_write: AtomicBool,
}
struct Observer(Arc<Sql>);
#[derive(Default)]
struct Observed {
    commit: bool,
    rollback: bool,
    scan: bool,
    rows: usize,
    write: bool,
}
impl Visit for Observed {
    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "rows_returned" {
            self.rows = value as usize;
        }
    }
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
    fn record_str(&mut self, field: &Field, value: &str) {
        if matches!(field.name(), "db.statement" | "summary") {
            let sql = value
                .to_ascii_lowercase()
                .replace(|c: char| c.is_ascii_whitespace() || c == '"', "");
            self.scan |=
                sql.contains("fromidentity_authority.providers") && sql.contains("provider_id<=$3");
            self.commit |= sql.trim_end_matches(';') == "commit";
            self.rollback |= sql.trim_end_matches(';') == "rollback";
            self.write |= sql.starts_with("updateidentity_authority.providersset");
        }
    }
}
impl<S: Subscriber> Layer<S> for Observer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == "sqlx::query" {
            self.0.statements.fetch_add(1, Ordering::Relaxed);
            let mut q = Observed::default();
            event.record(&mut q);
            if q.scan {
                self.0.candidates.fetch_add(q.rows, Ordering::Relaxed);
                self.0.scans.fetch_add(1, Ordering::Relaxed);
            }
            // This subscriber follows one serial operation. Count the settled transaction
            // once even when its batch updates several providers.
            if q.write {
                self.0.pending_write.store(true, Ordering::Relaxed);
            }
            if q.commit || q.rollback {
                let wrote = self.0.pending_write.swap(false, Ordering::Relaxed);
                if q.commit {
                    self.0.transactions.fetch_add(1, Ordering::Relaxed);
                    self.0
                        .writes
                        .fetch_add(usize::from(wrote), Ordering::Relaxed);
                }
            }
        }
    }
}

#[tokio::test]
async fn candidate_pages_and_write_transactions_follow_fixed_work() -> Result<()> {
    let oidc = ScriptedOidc::new(true);
    run(
        rss_audit_postgres::Integrity::Plain,
        Some(oidc.clone()),
        async |f| exercise(f, &oidc).await,
    )
    .await
}

async fn exercise(f: &Fixture, oidc: &ScriptedOidc) -> Result<()> {
    let s = service(f);
    // Contiguous populations exercise both boundaries; split changes must pay one write per page.
    for (n, changed) in [
        (8, vec![]),
        (8, (0..8).collect()),
        (9, (0..9).collect()),
        (64, vec![0]),
        (65, vec![63, 64]),
        (65, (0..65).collect()),
    ] {
        sqlx::query("DELETE FROM identity_authority.providers WHERE tenant_id=$1::uuid")
            .bind(A)
            .execute(&f.owner)
            .await?;
        let rows = ids(n);
        seed(f, &rows, false).await?;
        let stale: Vec<_> = changed.iter().map(|i| rows[*i]).collect();
        sqlx::query("UPDATE identity_authority.providers SET assurance_profile=$1 WHERE provider_id=ANY($2)").bind([0u8;32].as_slice()).bind(&stale).execute(&f.owner).await?;
        let sql = Arc::new(Sql::default());
        let before = oidc.fingerprints.load(Ordering::Relaxed);
        s.reconcile_assurance_profiles(binding(f.key.tenant), deadline())
            .with_subscriber(tracing_subscriber::registry().with(Observer(sql.clone())))
            .await?;
        ensure!(
            oidc.fingerprints.load(Ordering::Relaxed) - before == rows.len() + stale.len(),
            "fingerprints N={n} changed={changed:?}"
        );
        let pages = rows.len().div_ceil(64);
        let writes: usize = rows
            .chunks(64)
            .map(|page| {
                page.iter()
                    .filter(|id| stale.contains(id))
                    .count()
                    .div_ceil(8)
            })
            .sum();
        let observed = (
            sql.scans.load(Ordering::Relaxed),
            sql.candidates.load(Ordering::Relaxed),
            sql.writes.load(Ordering::Relaxed),
            sql.transactions.load(Ordering::Relaxed),
        );
        ensure!(
            observed == (pages, rows.len(), writes, 1 + pages + writes),
            "N={n} changed={changed:?} observations={observed:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn provider_lists_and_session_security_use_bounded_database_round_trips() -> Result<()> {
    run(
        rss_audit_postgres::Integrity::Plain,
        Some(ScriptedOidc::new(true)),
        read_cost,
    )
    .await
}
async fn read_cost(f: &Fixture) -> Result<()> {
    let service = service(f);
    let mut baseline = None;
    let mut previous = 0;
    for n in [1, 24, 1023] {
        let rows = ids(n);
        seed(f, &rows[previous..], false).await?;
        previous = rows.len();
        let list = Arc::new(Sql::default());
        let providers = service
            .list_providers(f.actor().await?, deadline())
            .with_subscriber(tracing_subscriber::registry().with(Observer(list.clone())))
            .await?;
        let security = Arc::new(Sql::default());
        let info = service
            .current_session_security(f.actor().await?, deadline())
            .with_subscriber(tracing_subscriber::registry().with(Observer(security.clone())))
            .await?;
        ensure!(providers.len() == rows.len() && info.eligible_step_up_providers.is_empty());
        let cost = (
            list.statements.load(Ordering::Relaxed),
            security.statements.load(Ordering::Relaxed),
        );
        ensure!(
            cost.0 > 0 && cost.1 > 0 && *baseline.get_or_insert(cost) == cost,
            "N={n}: list/security queries={cost:?}, baseline={baseline:?}"
        );
    }
    Ok(())
}
