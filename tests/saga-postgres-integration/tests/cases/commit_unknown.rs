use crate::{core_fixture::definition, pg, support::*};
use anyhow::{Context, Result, ensure};
use rss_saga::{DiagnosticPhase, ErrorKind, LeasePolicy};
use sqlx::PgPool;
use std::time::Duration;

async fn waiting(pool: &PgPool, query: &str, application: Option<&str>) -> Result<i32> {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let pid = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE datname=current_database()
              AND wait_event='SyncRep' AND query=$1 AND ($2::text IS NULL OR application_name=$2)",
            )
            .bind(query)
            .bind(application)
            .fetch_optional(pool)
            .await?;
            if let Some(pid) = pid {
                return anyhow::Ok(pid);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("target backend did not reach local WAL commit")?
}
async fn configure(pool: &PgPool, sql: &'static str) -> Result<()> {
    sqlx::query(sql).execute(pool).await?;
    sqlx::query("SELECT pg_reload_conf()").execute(pool).await?;
    Ok(())
}
#[tokio::test]
async fn lost_completion_ack_reopens_the_already_committed_receipt() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let s = scope()?;
        let d = definition(&["one"])?;
        let paused = PausedStep::default();
        let (worker, _) = single(store(db, &run).await?, &d, paused.clone())?;
        // Keep renewals away from the targeted completion transaction.
        let worker = worker.with_lease_policy(LeasePolicy::new(Duration::from_secs(60))?);
        register(worker.store(), s, &d, &run).await?;
        sqlx::query("CREATE TABLE public.ack_probe(n integer)")
            .execute(&db.admin)
            .await?;
        let fault = async {
            paused.entered.notified().await;
            configure(
                &db.admin,
                "ALTER SYSTEM SET synchronous_standby_names='missing_replica'",
            )
            .await?;
            // ref: PostgreSQL REL_17_STABLE src/backend/replication/syncrep.c
            let (done, mut stop) = tokio::sync::oneshot::channel();
            let probe = async {
                loop {
                    sqlx::query("INSERT INTO public.ack_probe VALUES (1)")
                        .execute(&db.admin)
                        .await?;
                    if stop.try_recv().is_ok() {
                        return anyhow::Ok(());
                    }
                }
            };
            let interrupt = async {
                waiting(&db.admin, "INSERT INTO public.ack_probe VALUES (1)", None).await?;
                paused.finish.notify_one();
                let pid = waiting(&db.admin, "COMMIT", Some("saga-worker")).await?;
                let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
                    .bind(pid)
                    .fetch_one(&db.admin)
                    .await?;
                ensure!(killed);
                done.send(())
                    .map_err(|_| anyhow::anyhow!("probe ended early"))?;
                configure(&db.admin, "ALTER SYSTEM RESET synchronous_standby_names").await
            };
            tokio::try_join!(probe, interrupt)?;
            anyhow::Ok(())
        };
        let (error, ()) = tokio::try_join!(
            async {
                anyhow::Ok(
                    worker
                        .run(s, 1, &c)
                        .await
                        .err()
                        .context("lost COMMIT was acknowledged")?,
                )
            },
            fault
        )?;
        ensure!(
            error.kind() == ErrorKind::CommitUnknown
                && error
                    .diagnostic()
                    .is_some_and(|d| d.phase() == DiagnosticPhase::Commit)
        );
        assert_forward(db, s, &d, true).await?;
        // Accelerate only expiry on this isolated server. Natural expiry is covered by the process case.
        sqlx::query("UPDATE rss_saga.instances SET expires_at=clock_timestamp() WHERE saga_id=$1")
            .bind(s.id())
            .execute(&db.admin)
            .await?;
        let (fresh, witness) = single(store(db, &run).await?, &d, PausedStep::default())?;
        let reference = fresh
            .run(s, 1, &c)
            .await?
            .success
            .context("missing committed result")?;
        ensure!(fresh.success_receipt(&reference, &witness, &c).await? == "original receipt");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelling_commit_retires_the_unsettled_connection() -> Result<()> {
    use rss_saga::{Control, Store as _};
    use tokio_util::sync::CancellationToken;
    pg::prove(async |db| {
        let run = Run::new();
        let pool = db.login.pool_with_connections(1).await?;
        let worker = rss_saga_postgres::PgStore::new(pool.clone(), &run.control()).await?;
        let s = scope()?;
        let d = definition(&["one"])?;
        let old: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&pool)
            .await?;
        configure(
            &db.admin,
            "ALTER SYSTEM SET synchronous_standby_names='unavailable'",
        )
        .await?;
        loop {
            let names: String = sqlx::query_scalar("SHOW synchronous_standby_names")
                .fetch_one(&pool)
                .await?;
            if names == "unavailable" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let cancel = CancellationToken::new();
        let clock = crate::core_fixture::Clock::new();
        let control = Control::new(&clock, Duration::from_secs(30), &cancel);
        let interrupt = async {
            ensure!(waiting(&db.admin, "COMMIT", Some("saga-worker")).await? == old);
            cancel.cancel();
            anyhow::Ok(())
        };
        let (error, ()) = tokio::try_join!(
            async {
                anyhow::Ok(
                    worker
                        .register(s, &d, crate::core_fixture::history_capacity()?, &control)
                        .await
                        .err()
                        .context("client acknowledged commit")?,
                )
            },
            interrupt
        )?;
        configure(&db.admin, "ALTER SYSTEM RESET synchronous_standby_names").await?;
        ensure!(error.kind() == ErrorKind::CommitUnknown, "{error:?}");
        let new: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&pool)
            .await?;
        ensure!(new != old, "unsettled backend was reused");
        loop {
            let present: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid=$1)")
                    .bind(old)
                    .fetch_one(&db.admin)
                    .await?;
            if !present {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
    .await
}
