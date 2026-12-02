use super::*;
use anyhow::Context as _;
#[tokio::test]
async fn final_allocation_drains_admission_and_rollback_reopens_the_slot() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], async |db| {
        let store = store(db).await?;
        let s = scope(pg::TENANT, "allocator", "one")?;
        activate(&store, &s, None).await?;
        sqlx::query(
            "INSERT INTO rss_observation.journals(tenant_id,last_position) VALUES($1::uuid,$2)",
        )
        .bind(pg::TENANT)
        .bind(i64::MAX - 1)
        .execute(&db.admin)
        .await?;
        let mut allocator = db.admin.begin().await?;
        sqlx::query("SELECT 1 FROM rss_observation.journals FOR UPDATE")
            .execute(&mut *allocator)
            .await?;
        let partial = report(&s, "partial", 1, Body::Partial(vec![]))?;
        store.receive(&partial, deadline()).await?;
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT count(*) FROM rss_observation.batches WHERE log_position IS NULL"
            )
            .await?,
            1
        );
        allocator.rollback().await?;
        let admitted = scope(pg::TENANT, "independent", "one")?;
        activate(&store, &admitted, None).await?;
        let pending = report(&admitted, "in-flight", 1, Body::Partial(vec![]))?;
        let (gate, gate_pid) = block_commit(db).await?;
        let final_batch = snapshot(&s, "last", 2)?;
        let race = async {
            let partial_pid = barrier::waiting(&db.admin, gate_pid, Some("COMMIT")).await?;
            let cancel = async {
                let writer = barrier::waiting(&db.admin, partial_pid, None).await?;
                anyhow::ensure!(
                    sqlx::query_scalar::<_, bool>("SELECT pg_cancel_backend($1)")
                        .bind(writer)
                        .fetch_one(&db.admin)
                        .await?
                );
                anyhow::Ok(())
            };
            let (out, ()) = tokio::try_join!(
                async { anyhow::Ok(store.receive(&final_batch, deadline()).await) },
                cancel
            )?;
            gate.rollback().await?;
            anyhow::Ok(out)
        };
        let (_, out) = tokio::try_join!(
            async { anyhow::Ok(store.receive(&pending, deadline()).await?) },
            race
        )?;
        assert_eq!(
            out.err()
                .context("operation unexpectedly succeeded")?
                .kind(),
            ErrorKind::Deadline
        );
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT last_position FROM rss_observation.journals"
            )
            .await?,
            i64::MAX - 1
        );
        assert!(matches!(
            store
                .lookup(&read(&s)?, final_batch.batch().id(), deadline())
                .await?,
            LookupOutcome::NotFound
        ));
        assert!(matches!(
            store
                .lookup(&read(&admitted)?, pending.batch().id(), deadline())
                .await?,
            LookupOutcome::Found(_)
        ));
        store.receive(&final_batch, deadline()).await?;
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT last_position FROM rss_observation.journals"
            )
            .await?,
            i64::MAX
        );
        let fresh = scope(pg::TENANT, "fresh", "one")?;
        activate(&store, &fresh, None).await?;
        for scope in [&s, &fresh] {
            for body in [Body::Partial(vec![]), Body::Snapshot(vec![])] {
                let input = report(scope, "closed", 3, body)?;
                assert_eq!(
                    store
                        .receive(&input, deadline())
                        .await
                        .err()
                        .context("operation unexpectedly succeeded")?
                        .kind(),
                    ErrorKind::Invariant
                );
                assert!(matches!(
                    store
                        .lookup(&read(scope)?, input.batch().id(), deadline())
                        .await?,
                    LookupOutcome::NotFound
                ));
            }
        }
        assert!(matches!(
            store.receive(&final_batch, deadline()).await?,
            ReceiveOutcome::Replay(_)
        ));
        let other = scope(pg::OTHER, "allocator", "one")?;
        activate(&store, &other, None).await?;
        store
            .receive(&snapshot(&other, "first", 0)?, deadline())
            .await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT last_position FROM rss_observation.journals WHERE tenant_id=$1::uuid"
            )
            .bind(pg::OTHER)
            .fetch_one(&db.admin)
            .await?,
            1
        );
        Ok(())
    })
    .await
}
