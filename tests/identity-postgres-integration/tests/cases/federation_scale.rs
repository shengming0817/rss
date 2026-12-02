//! Count completed SQLx statements on just the measured operation's future.
use crate::{
    providers::{ids, seed},
    support::*,
    upstream::*,
};
use anyhow::{Result, ensure};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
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
    scans: AtomicUsize,
    candidates: AtomicUsize,
    transactions: AtomicUsize,
    writes: AtomicUsize,
}
struct Observer(Arc<Sql>);
#[derive(Default)]
struct Observed {
    binding: bool,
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
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if matches!(field.name(), "db.statement" | "summary") {
            let sql = format!("{value:?}");
            self.scan |= sql.contains("provider_id<=$3");
            self.binding |= sql.contains("set_config('rss.storage_target'");
            self.write |= sql.contains("identity_authority.tenants WHERE tenant_id=")
                && sql.contains("FOR UPDATE");
        }
    }
}
impl<S: Subscriber> Layer<S> for Observer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == "sqlx::query" {
            let mut q = Observed::default();
            event.record(&mut q);
            if q.scan {
                self.0.candidates.fetch_add(q.rows, Ordering::Relaxed);
                self.0.scans.fetch_add(1, Ordering::Relaxed);
            }
            self.0
                .transactions
                .fetch_add(usize::from(q.binding), Ordering::Relaxed);
            self.0
                .writes
                .fetch_add(usize::from(q.write), Ordering::Relaxed);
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
