use crate::{core_fixture::definition, pg, support::*};
use anyhow::{Context, Result, ensure};
use rss_saga::Status;
use rss_saga_postgres::CloseOutcome;

#[tokio::test]
async fn intent_precedes_action_and_completion_reopens_with_receipt() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let s = scope()?;
        let d = definition(&["one"])?;
        let paused = PausedStep::default();
        let (worker, _) = single(store(db, &run).await?, &d, paused.clone())?;
        register(worker.store(), s, &d, &run).await?;
        let observe = async {
            paused.entered.notified().await;
            assert_forward(db, s, &d, false).await?;
            paused.finish.notify_one();
            anyhow::Ok(())
        };
        let (report, ()) = tokio::try_join!(async { Ok(worker.run(s, 1, &c).await?) }, observe)?;
        ensure!(report.head().status() == Status::Succeeded);
        ensure!(worker.store().close(&c).await == CloseOutcome::Drained);
        assert_forward(db, s, &d, true).await?;
        let (fresh, witness) = single(store(db, &run).await?, &d, PausedStep::default())?;
        let reference = report.success.context("missing success")?;
        ensure!(fresh.success_receipt(&reference, &witness, &c).await? == "original receipt");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn replay_withholds_a_receipt_larger_than_its_persisted_charge() -> Result<()> {
    use crate::core_fixture::{Action, Effects, read_budget};
    use rss_saga::{ErrorKind, Store as _};
    use sqlx::Row as _;
    use std::{sync::Arc, time::Duration};
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let s = scope()?;
        let d = definition(&["one"])?;
        let pool = db.login.pool_with_connections(1).await?;
        let store = rss_saga_postgres::PgStore::new(pool.clone(), &c).await?;
        let (worker, _) = single(
            store.clone(),
            &d,
            Action {
                name: "one",
                fail: false,
                effects: Arc::new(Effects::default()),
            },
        )?;
        register(&store, s, &d, &run).await?;
        ensure!(worker.run(s, 1, &c).await?.head().status() == Status::Succeeded);
        let lease = store.claim(s, Duration::from_secs(30), &c).await?;
        // Model corruption after admission on this dedicated server. Only the receipt changes.
        sqlx::raw_sql(
            "ALTER TABLE rss_saga.journal DROP CONSTRAINT saga_history_journal;
            UPDATE rss_saga.journal SET protected=jsonb_build_object('padding',repeat('x',8192))
            WHERE kind='ForwardApplied'",
        )
        .execute(&db.admin)
        .await?;
        let refused = store
            .snapshot(&lease, read_budget()?, &c)
            .await
            .err()
            .context("corrupt receipt accepted")?;
        ensure!(refused.kind() == ErrorKind::HistoryReadLimit, "{refused:?}");
        // Observe the actual prepared replay projection. A client-side bounded check alone
        // would return the same error after SQLx had already received the oversized value.
        let query: String = sqlx::query_scalar(
            "SELECT statement FROM pg_prepared_statements
            WHERE cardinality(parameter_types)=4 AND statement ILIKE '%FROM rss_saga.journal%'
            ORDER BY prepare_time DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await?;
        let mut observer = pool.begin().await?;
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *observer)
            .await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(s.tenant().to_string())
            .execute(&mut *observer)
            .await?;
        // Only the adapter and this test prepare statements on this private one-connection pool.
        let rows = sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(s.tenant().to_string())
            .bind(s.id())
            .bind(3i64)
            .bind((rss_saga::EVENT_BYTES + rss_saga::RECEIPT_BYTES) as i64)
            .fetch_all(&mut *observer)
            .await?;
        observer.rollback().await?;
        ensure!(rows.len() == 2);
        let last = &rows[1];
        ensure!(
            !last.try_get::<bool, _>("bounded")?
                && last
                    .try_get::<Option<serde_json::Value>, _>("protected")?
                    .is_none(),
            "server sent overcharged receipt"
        );
        assert_forward(db, s, &d, true).await?;
        Ok(())
    })
    .await
}
