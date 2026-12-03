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
            assert!(!page.more, "the cold ticket ends the original window");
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

#[tokio::test]
async fn hot_and_future_prefixes_can_reach_an_off_cursor_due_sample() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], off_cursor_samples).await
}

async fn off_cursor_samples(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    let holder = target(pg::TENANT, "holder", "active")?;
    wake(&store, &holder, &["busy"], &c).await?;
    let _live = claim(&store, &holder, &c).await?;
    let scan_version = || {
        sqlx::query_scalar::<_, String>(
            "SELECT xmin::text FROM rss_reconcile.scans WHERE reconciler='holder'",
        )
    };
    let before = scan_version().fetch_one(&db.admin).await?;
    let empty = store.claim_due(holder.scope(), 1, 2, LEASE, &c).await?;
    assert!(empty.claims.is_empty() && !empty.more);
    assert_eq!(scan_version().fetch_one(&db.admin).await?, before);
    let hot = sample_queue(db, &store, "hot", &c).await?;
    // Two budget positions cannot reach the three distant tickets by walking the prefix.
    let page = store.claim_due(hot.scope(), 1, 2, LEASE, &c).await?;
    assert_eq!(
        page.claims.iter().map(|x| x.target()).collect::<Vec<_>>(),
        [&hot]
    );
    retry_sample_after_unlock(db, &store, &c).await
}

async fn retry_sample_after_unlock(
    db: &pg::Database,
    store: &PgStore,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let future = sample_queue(db, store, "future", c).await?;
    sqlx::query("UPDATE rss_reconcile.targets SET next_run=now()+interval '1 day' WHERE reconciler='future' AND entity LIKE 'prefix-%'").execute(&db.admin).await?;
    let mut lock = db.admin.begin().await?;
    sqlx::query("SELECT entity FROM rss_reconcile.targets WHERE reconciler='future' AND entity='sample-a' FOR UPDATE").fetch_one(&mut *lock).await?;
    let skipped = store.claim_due(future.scope(), 1, 1, LEASE, c).await?;
    assert!(skipped.claims.is_empty() && skipped.more);
    lock.rollback().await?;
    let resumed = store.claim_due(future.scope(), 1, 1, LEASE, c).await?;
    assert_eq!(
        resumed
            .claims
            .iter()
            .map(|x| x.target())
            .collect::<Vec<_>>(),
        [&future]
    );
    Ok(())
}

async fn sample_queue(
    db: &pg::Database,
    store: &PgStore,
    scope: &str,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<rss_reconcile::Target> {
    for id in ["prefix-a", "prefix-b", "prefix-c", "prefix-d"] {
        wake(store, &target(pg::TENANT, scope, id)?, &["busy"], c).await?;
    }
    for id in ["sample-a", "sample-b", "sample-c"] {
        wake(store, &target(pg::TENANT, scope, id)?, &[], c).await?;
    }
    sqlx::query("UPDATE rss_reconcile.targets SET next_run=now()-interval '1 day' WHERE reconciler=$1 AND entity LIKE 'sample-%'").bind(scope).execute(&db.admin).await?;
    target(pg::TENANT, scope, "sample-a")
}
