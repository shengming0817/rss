use crate::{pg, support::*};
use rss_reconcile::{Completion, DurableStore, ErrorKind, ResourceSet};
use rss_reconcile_postgres::{PgOperationError, PgStore};

#[tokio::test]
async fn later_locked_resource_releases_partial_locks_before_claim_transaction_ends()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], partial_locks).await
}

async fn partial_locks(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    let t = target(pg::TENANT, "lock-skip", "both")?;
    wake(&store, &t, &["a", "z"], &c).await?;
    let mut blocker = db.admin.begin().await?;
    sqlx::query("SELECT resource FROM rss_reconcile.resources WHERE resource='z' FOR UPDATE")
        .fetch_one(&mut *blocker)
        .await?;
    // Keep the outer runtime transaction open: after COMMIT even a leaked first lock would be free.
    let mut scanning = pg::begin(&db.writer, pg::TENANT).await?;
    let n: i32 = sqlx::query_scalar(
        "SELECT cardinality(claims) FROM rss_reconcile.claim_due($1::uuid,'lock-skip',1,1,60000)",
    )
    .bind(pg::TENANT)
    .fetch_one(&mut *scanning)
    .await?;
    assert_eq!(n, 0);
    let mut observer = db.admin.begin().await?;
    sqlx::query(
        "SELECT resource FROM rss_reconcile.resources WHERE resource='a' FOR UPDATE NOWAIT",
    )
    .fetch_one(&mut *observer)
    .await?;
    observer.rollback().await?;
    scanning.commit().await?;
    blocker.rollback().await?;
    let claimed = claim(&store, &t, &c).await?;
    store.finish(&claimed, Completion::Converged, &c).await?;
    Ok(())
}

#[tokio::test]
async fn older_multi_resource_waiter_keeps_its_place_across_scopes_and_rebinding()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], resource_queue).await
}

async fn resource_queue(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    let holder = target(pg::TENANT, "holder", "holder")?;
    let old = target(pg::TENANT, "older", "older")?;
    let young = target(pg::TENANT, "younger", "younger")?;
    let other = target(pg::OTHER, "older", "older")?;
    wake(&store, &holder, &["busy"], &c).await?;
    let held = claim(&store, &holder, &c).await?;
    wake(&store, &old, &["busy", "free"], &c).await?;
    assert_blocked(&store, &old, &c).await?;
    stable_waiter(db, &store, &old, &c).await?;
    wake(&store, &young, &["free"], &c).await?;
    assert_blocked(&store, &young, &c).await?;
    isolated_tenant(db, &store, &other, &c).await?;
    store.finish(&held, Completion::Converged, &c).await?;
    assert_blocked(&store, &young, &c).await?;
    rebind(&store, &old, &young, &c).await?;
    reject_changed_policy(db, &c).await
}

async fn rebind(
    store: &PgStore,
    old: &rss_reconcile::Target,
    young: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let first = claim(store, old, c).await?;
    store
        .bind_resources(
            old,
            &ResourceSet::new(old.scope().tenant(), ["replacement"])?,
            c,
        )
        .await?;
    let result: Result<rss_reconcile::ReconcileStep<()>, _> = store
        .protect(&first, c, (), |_, _| {
            Box::pin(async { Err(PgOperationError::rejected()) })
        })
        .await;
    assert!(matches!(result,Err(e) if e.kind()==ErrorKind::BindingChanged));
    assert_blocked(store, young, c).await?;
    store.release(&first, c).await?;
    let second = claim(store, young, c).await?;
    store.finish(&second, Completion::Converged, c).await?;
    Ok(())
}

async fn assert_blocked(
    store: &PgStore,
    target: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    assert!(
        store
            .claim_due(target.scope(), 1, 2, LEASE, c)
            .await?
            .claims
            .is_empty()
    );
    Ok(())
}

async fn isolated_tenant(
    db: &pg::Database,
    store: &PgStore,
    other: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    wake(store, other, &["busy", "free"], c).await?;
    let independent = claim(store, other, c).await?;
    let mut scoped = pg::begin(&db.writer, pg::OTHER).await?;
    let visible: Vec<String> =
        sqlx::query_scalar("SELECT tenant_id::text FROM rss_reconcile.targets")
            .fetch_all(&mut *scoped)
            .await?;
    assert_eq!(visible, [pg::OTHER]);
    let refused = sqlx::query("SELECT rss_reconcile.wake($1::uuid,'denied','foreign','{}')")
        .bind(pg::TENANT)
        .execute(&mut *scoped)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("restricted write succeeded"))?;
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("P1001")
    );
    scoped.rollback().await?;
    denied_writes(db).await?;
    store.finish(&independent, Completion::Converged, c).await?;
    Ok(())
}

async fn stable_waiter(
    db: &pg::Database,
    store: &PgStore,
    old: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let declarations = || {
        sqlx::query_as::<_, (String, i64, String)>(
            "SELECT resource,waiting_ticket,xmin::text FROM rss_reconcile.target_resources
         WHERE reconciler='older' AND waiting_ticket IS NOT NULL ORDER BY resource",
        )
    };
    let before = declarations().fetch_all(&db.admin).await?;
    assert_eq!(before.len(), 2);
    assert_blocked(store, old, c).await?;
    assert_eq!(declarations().fetch_all(&db.admin).await?, before);
    Ok(())
}

async fn reject_changed_policy(
    db: &pg::Database,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    sqlx::query("ALTER POLICY tenant_scope ON rss_reconcile.targets USING(true)")
        .execute(&db.admin)
        .await?;
    assert!(
        matches!(PgStore::new(db.writer.clone(), c).await, Err(e) if e.kind() == ErrorKind::StorageContract)
    );
    Ok(())
}

async fn denied_writes(db: &pg::Database) -> anyhow::Result<()> {
    let unscoped: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_reconcile.targets")
        .fetch_one(&db.writer)
        .await?;
    assert_eq!(unscoped, 0);
    let refused = sqlx::query("UPDATE rss_reconcile.targets SET epoch=0")
        .execute(&db.writer)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("restricted write succeeded"))?;
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("42501")
    );
    let denied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rss_reconcile.targets WHERE reconciler='denied'")
            .fetch_one(&db.admin)
            .await?;
    assert_eq!(denied, 0);
    Ok(())
}
