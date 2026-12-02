use crate::{pg, support::*};
use rss_reconcile::{Completion, DurableStore};
use rss_reconcile_postgres::PgStore;
use std::collections::BTreeSet;

#[tokio::test]
async fn bounded_pages_pass_locked_and_busy_work_then_revisit_a_previous_ticket()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], scan_locked_queue).await
}

async fn scan_locked_queue(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    let holder = target(pg::TENANT, "separate", "holder")?;
    wake(&store, &holder, &["busy"], &c).await?;
    let held = claim(&store, &holder, &c).await?;
    let (head, cold) = seed_window(&store, &c).await?;
    let mut blocker = db.admin.begin().await?;
    sqlx::query("SELECT entity FROM rss_reconcile.targets WHERE entity='locked' FOR UPDATE")
        .fetch_one(&mut *blocker)
        .await?;
    let first = store.claim_due(head.scope(), 1, 1, LEASE, &c).await?;
    assert!(first.claims.is_empty() && first.more);
    let late = target(pg::TENANT, "page", "new-window")?;
    wake(&store, &late, &[], &c).await?;
    // Five original tickets, one scan position per page. The head remains locked.
    claim_cold(&store, &cold, &c).await?;
    blocker.rollback().await?;
    revisit(&store, &head, &c).await?;
    store.release(&held, &c).await?;
    Ok(())
}

async fn claim_cold(
    store: &PgStore,
    cold: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    for _ in 0..5 {
        let page = store.claim_due(cold.scope(), 1, 1, LEASE, c).await?;
        if let Some(found) = page.claims.into_iter().next() {
            assert_eq!(found.target(), cold);
            store.finish(&found, Completion::Converged, c).await?;
            return Ok(());
        }
        assert!(page.more);
    }
    anyhow::bail!("cold target starved")
}

async fn revisit(
    store: &PgStore,
    head: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let mut seen = BTreeSet::new();
    for _ in 0..12 {
        for found in store.claim_due(head.scope(), 1, 1, LEASE, c).await?.claims {
            seen.insert(found.target().entity().to_owned());
            store.finish(&found, Completion::Converged, c).await?;
        }
        if seen.len() == 2 {
            break;
        }
    }
    assert_eq!(
        seen,
        BTreeSet::from(["locked".to_owned(), "new-window".to_owned()])
    );
    Ok(())
}

async fn seed_window(
    store: &PgStore,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<(rss_reconcile::Target, rss_reconcile::Target)> {
    let head = target(pg::TENANT, "page", "locked")?;
    wake(store, &head, &[], c).await?;
    for item in ["wait-a", "wait-b", "wait-c"] {
        wake(store, &target(pg::TENANT, "page", item)?, &["busy"], c).await?;
    }
    let cold = target(pg::TENANT, "page", "cold")?;
    wake(store, &cold, &[], c).await?;
    Ok((head, cold))
}
