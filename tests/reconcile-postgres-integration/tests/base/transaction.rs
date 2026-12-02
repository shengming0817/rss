use crate::{barrier, pg, support::*};
use rss_reconcile::{ErrorKind, ResourceSet};
use rss_reconcile_postgres::{PgOperationError, PgStore, PgTransaction};

async fn business(tx: &mut PgTransaction<'_>, id: &'static str) -> Result<(), PgOperationError> {
    tx.with_connection(move |conn| {
        Box::pin(async move {
            sqlx::query("INSERT INTO public.business_changes VALUES ($1)")
                .bind(id)
                .execute(conn)
                .await?;
            Ok(())
        })
    })
    .await
}

async fn durable(db: &pg::Database, id: &str) -> anyhow::Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM public.business_changes WHERE id=$1),
        (SELECT count(*) FROM rss_reconcile.targets WHERE entity=$1),
        (SELECT count(*) FROM rss_reconcile.target_resources WHERE entity=$1 AND resource='business')")
        .bind(id).fetch_one(&db.admin).await?)
}

#[tokio::test]
async fn business_and_schedule_share_settlement_including_unacknowledged_commit()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], settlement).await
}

async fn settlement(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    confirmed(db, &store, &c).await?;
    let mut blocker = barrier::hold_commit(&db.admin).await?;
    let t = target(pg::TENANT, "atomic", "unknown")?;
    let keys = ResourceSet::new(t.scope().tenant(), ["business"])?;
    let attempt = store.wake_with(&t, &keys, &c, (), |_, tx| Box::pin(business(tx, "unknown")));
    let (outcome, retired) = tokio::join!(
        attempt,
        barrier::cancel_commit(&db.admin, &mut blocker, &budget.cancel, || Ok(()))
    );
    let pid = retired?;
    assert!(matches!(outcome,Err(e) if e.kind()==ErrorKind::CommitUnknown));
    blocker.rollback().await?;
    barrier::wait_retired(&db.admin, pid).await?;
    assert!(matches!(
        durable(db, "unknown").await?,
        (0, 0, 0) | (1, 1, 1)
    ));
    Ok(())
}

async fn confirmed(
    db: &pg::Database,
    store: &PgStore,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    for (id, commit) in [("commit", true), ("rollback", false)] {
        let t = target(pg::TENANT, "atomic", id)?;
        let keys = ResourceSet::new(t.scope().tenant(), ["business"])?;
        let attempt = store
            .wake_with(&t, &keys, c, (), move |_, tx| {
                Box::pin(async move {
                    business(tx, id).await?;
                    if commit {
                        Ok(())
                    } else {
                        Err(PgOperationError::rejected())
                    }
                })
            })
            .await;
        if commit {
            attempt?;
        } else {
            assert!(matches!(attempt,Err(e) if e.kind()==ErrorKind::Permanent));
        }
        let expected = i64::from(commit);
        assert_eq!(durable(db, id).await?, (expected, expected, expected));
    }
    Ok(())
}
