use crate::{pg, support::*};
use rss_reconcile::{Completion, DurableStore, ErrorKind, ReconcileStep};
use rss_reconcile_postgres::{PgOperationError, PgStore, ProtectedStep};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

#[tokio::test]
async fn one_epoch_commits_after_the_previous_writer_expires() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], takeover).await
}

async fn takeover(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let (a, b) = stores(db, &c).await?;
    let t = target(pg::TENANT, "takeover", "row")?;
    wake(&a, &t, &["shared"], &c).await?;
    let old = compete(&a, &b, &t, &c).await?;
    expire_during_write(db, &a, &b, &old, &c).await?;
    let fresh = claim(&b, &t, &c).await?;
    assert!(fresh.epoch() > old.epoch());
    assert_fenced(a.renew(&old, LEASE, &c).await);
    assert_fenced(a.release(&old, &c).await);
    let stale: Result<ReconcileStep<()>, _> = a
        .protect(&old, &c, (), |_, _| {
            Box::pin(async { Err(PgOperationError::rejected()) })
        })
        .await;
    assert_fenced(stale);
    assert_fenced(a.finish(&old, Completion::Converged, &c).await);
    commit_current(db, &b, &fresh, &c).await?;
    assert_eq!(
        b.close(&c).await,
        rss_reconcile_postgres::CloseOutcome::Drained
    );
    Ok(())
}

fn assert_fenced<T>(result: Result<T, rss_reconcile::Error>) {
    assert_eq!(result.err().map(|e| e.kind()), Some(ErrorKind::Fenced));
}

async fn expire_during_write(
    db: &pg::Database,
    a: &PgStore,
    b: &PgStore,
    old: &rss_reconcile_postgres::PgClaim,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let rival = target(pg::TENANT, "another-scope", "rival")?;
    wake(b, &rival, &["shared"], c).await?;
    a.renew(old, Duration::from_secs(4), c).await?;
    let (entered, inside) = tokio::sync::oneshot::channel();
    let (resume, resumed) = tokio::sync::oneshot::channel();
    let write = a.protect(old, c, Some((entered, resumed)), |signals, tx| {
        Box::pin(async move {
            let (entered, resumed) = signals.take().ok_or_else(PgOperationError::rejected)?;
            tx.with_connection(|conn| {
                Box::pin(async {
                    sqlx::query("INSERT INTO public.business_changes VALUES ('expired')")
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .await?;
            entered
                .send(())
                .map_err(|()| PgOperationError::rejected())?;
            resumed.await.map_err(PgOperationError::unavailable)?;
            Ok(ProtectedStep::Ready(()))
        })
    });
    let compete = async {
        inside.await?;
        // Use the actual database lease deadline while the first backend still owns the row lock.
        sqlx::query("SELECT pg_sleep(GREATEST(0,extract(epoch FROM lease_until-clock_timestamp())::float8)) FROM rss_reconcile.targets WHERE entity='row'")
                .fetch_one(&db.admin).await?;
        for scope in [old.target().scope(), rival.scope()] {
            let page = b.claim_due(scope, 1, 1, LEASE, c).await?;
            anyhow::ensure!(
                page.claims.is_empty(),
                "a live transaction lost its row or resource lock"
            );
        }
        resume
            .send(())
            .map_err(|()| anyhow::anyhow!("protected writer stopped"))?;
        anyhow::Ok(())
    };
    let (expired, competing) = tokio::join!(write, compete);
    competing?;
    assert_fenced(expired);
    let claimed = claim(b, &rival, c).await?;
    b.finish(&claimed, Completion::Converged, c).await?;
    assert_eq!(
        pg::count(
            &db.admin,
            "SELECT count(*) FROM rss_reconcile.targets WHERE result='applied'"
        )
        .await?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn exhausted_second_epoch_rolls_back_the_whole_claim_page() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], batch_rollback).await
}

async fn batch_rollback(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    let first = target(pg::TENANT, "batch", "first")?;
    let last = target(pg::TENANT, "batch", "second")?;
    wake(&store, &first, &["first"], &c).await?;
    wake(&store, &last, &["second"], &c).await?;
    sqlx::query("UPDATE rss_reconcile.targets SET epoch=9223372036854775807 WHERE entity='second'")
        .execute(&db.admin)
        .await?;
    assert!(
        matches!(store.claim_due(first.scope(),2,2,LEASE,&c).await,Err(e) if e.kind()==ErrorKind::InvalidInput)
    );
    assert_eq!(pg::count(&db.admin,"SELECT count(*) FROM rss_reconcile.targets WHERE token IS NOT NULL OR (entity='first' AND epoch<>0)").await?,0);
    assert_eq!(
        pg::count(
            &db.admin,
            "SELECT count(*) FROM rss_reconcile.resources WHERE owner_token IS NOT NULL"
        )
        .await?,
        0
    );
    assert_eq!(
        pg::count(
            &db.admin,
            "SELECT count(*) FROM rss_reconcile.scans WHERE cursor_ticket=0 AND high_watermark=0"
        )
        .await?,
        1
    );
    Ok(())
}

async fn commit_current(
    db: &pg::Database,
    b: &PgStore,
    fresh: &rss_reconcile_postgres::PgClaim,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let applied = b
        .protect(fresh, c, (), |_, tx| {
            Box::pin(async {
                tx.with_connection(|conn| {
                    Box::pin(async {
                        sqlx::query("INSERT INTO public.business_changes VALUES ('current')")
                            .execute(conn)
                            .await?;
                        Ok(())
                    })
                })
                .await?;
                Ok(ProtectedStep::Ready(()))
            })
        })
        .await?;
    assert!(matches!(applied, ReconcileStep::Ready(())));
    // Wake arrives after the protected effect but before the worker settles its old view.
    wake(b, fresh.target(), &["shared"], c).await?;
    b.finish(fresh, Completion::Converged, c).await?;
    let reawakened = claim(b, fresh.target(), c).await?;
    b.finish(&reawakened, Completion::Converged, c).await?;
    let effects: Vec<String> = sqlx::query_scalar("SELECT id FROM public.business_changes")
        .fetch_all(&db.admin)
        .await?;
    assert_eq!(effects, ["current"]);
    Ok(())
}

async fn compete(
    a: &PgStore,
    b: &PgStore,
    t: &rss_reconcile::Target,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<rss_reconcile_postgres::PgClaim> {
    let (x, y) = tokio::try_join!(
        a.claim_due(t.scope(), 1, 1, LEASE, c),
        b.claim_due(t.scope(), 1, 1, LEASE, c)
    )?;
    let mut winners = x.claims.into_iter().chain(y.claims);
    let old = winners
        .next()
        .ok_or_else(|| anyhow::anyhow!("neither contender won"))?;
    assert!(winners.next().is_none());
    Ok(old)
}

async fn stores(
    db: &pg::Database,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<(PgStore, PgStore)> {
    let a = PgStore::new(db.writer.clone(), c).await?;
    let other_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(db.writer.connect_options().as_ref().clone())
        .await?;
    let b = PgStore::new(other_pool, c).await?;
    Ok((a, b))
}
