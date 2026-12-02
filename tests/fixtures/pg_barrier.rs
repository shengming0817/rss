//! Observe an actual server lock before advancing a concurrent writer or interrupting COMMIT.
use anyhow::Context;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::time::Duration;

pub async fn pid(connection: &mut PgConnection) -> anyhow::Result<i32> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await?)
}

pub async fn waiting(pool: &PgPool, blocker: i32, statement: Option<&str>) -> anyhow::Result<i32> {
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let waiter = sqlx::query_scalar::<_, i32>(
                "SELECT pid FROM pg_stat_activity
                WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
                AND ($2::text IS NULL OR query=$2)",
            )
            .bind(blocker)
            .bind(statement)
            .fetch_optional(pool)
            .await?;
            if let Some(pid) = waiter {
                return Ok(pid);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("expected backend never waited on the test lock")?
}

pub async fn hold_commit(pool: &PgPool) -> anyhow::Result<Transaction<'static, Postgres>> {
    sqlx::raw_sql(
        "CREATE FUNCTION public.wait_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(3460); RETURN NEW; END $$;
        CREATE CONSTRAINT TRIGGER wait_at_commit AFTER INSERT ON public.business_changes
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.wait_at_commit()",
    )
    .execute(pool)
    .await?;
    let mut blocker = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(3460)")
        .execute(&mut *blocker)
        .await?;
    Ok(blocker)
}

pub async fn interrupt_commit(
    pool: &PgPool,
    mut blocker: Transaction<'_, Postgres>,
    while_blocked: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let writer = waiting(pool, pid(&mut blocker).await?, Some("COMMIT")).await?;
    while_blocked()?;
    let retired: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1, 5000)")
        .bind(writer)
        .fetch_one(pool)
        .await?;
    anyhow::ensure!(retired, "blocked commit backend was not terminated");
    blocker.rollback().await?;
    Ok(())
}
