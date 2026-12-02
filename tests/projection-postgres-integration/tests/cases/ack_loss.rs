use super::{pg, support::*};
use anyhow::{Context as _, ensure};
use rss_projection::PageBudget;
use rss_projection::{RunLimit, Stop, run_batched};
use rss_projection_postgres::append_in_transaction;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::time::Duration;

async fn wal_probe(pool: &PgPool, sql: &'static str) -> anyhow::Result<()> {
    loop {
        sqlx::query(sql).execute(pool).await?;
        tokio::task::yield_now().await;
    }
}

async fn waiting(pool: &PgPool, query: &str, user: &str) -> anyhow::Result<i32> {
    tokio::time::timeout(Duration::from_secs(8),async {
        loop {
            if let Some(pid)=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event='SyncRep' AND query=$1 AND usename=$2")
                .bind(query).bind(user).fetch_optional(pool).await? {return anyhow::Ok(pid)}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.context("PostgreSQL did not reach the post-WAL-commit replication wait")?
}
#[tokio::test]
async fn durable_commit_without_ack_resumes_at_the_settled_page() -> anyhow::Result<()> {
    prove(lose_ack).await
}
async fn lose_ack(db: &crate::pg::Database, f: &Fixture) -> anyhow::Result<()> {
    let c = f.control();
    let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
    for id in ["a", "b"] {
        append_in_transaction(&mut tx, f.scope.source(), id, id.as_bytes(), &c).await?;
    }
    tx.commit().await?;
    let exec = f.worker(Write).await?;
    let limits = RunLimit::new(PageBudget::new(2, 8)?, 4)?;
    let report = interrupt_commit(db, run_batched(&f.store, &exec, &c, limits)).await?;
    let error = report
        .into_result()
        .err()
        .context("commit unexpectedly acknowledged")?;
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(error.diagnostic().map(|d| d.phase()), Some(Phase::Commit));
    verify_replay(db, f, limits).await
}
async fn verify_replay(db: &pg::Database, f: &Fixture, limits: RunLimit) -> anyhow::Result<()> {
    let c = f.control();
    let fresh = PgPoolOptions::new()
        .connect_with((*db.writer.connect_options()).clone())
        .await?;
    let reopened = PgStore::new(fresh.clone(), &c).await?;
    let worker = reopened.projection(reopened.takeover(&f.scope, &DEFINITION, &c).await?, Write)?;
    for id in ["a", "b"] {
        assert!(
            matches!(reopened.receipt_status(&ReceiptQuery::new(f.scope.clone(),DEFINITION,id)?,&c).await?,ReceiptStatus::Settled(cp) if cp.position==Some(Position::new(1)?))
        );
    }
    let report = run_batched(&reopened, &worker, &c, limits)
        .await
        .into_result()?;
    assert_eq!(
        (report.stop, report.applied, report.position),
        (Stop::CaughtUp, 0, Some(Position::new(1)?))
    );
    durable(&db.admin, Some(1), &["a", "b"], &["a", "b"]).await?;
    fresh.close().await;
    Ok(())
}

async fn interrupt_commit(
    db: &pg::Database,
    run: impl std::future::IntoFuture<Output = rss_projection::Report>,
) -> anyhow::Result<rss_projection::Report> {
    let probe_sql = "INSERT INTO public.replication_probe VALUES (1)";
    sqlx::query("CREATE TABLE public.replication_probe(n integer)")
        .execute(&db.admin)
        .await?;
    sqlx::query("ALTER SYSTEM SET synchronous_standby_names='missing_fixture_standby'")
        .execute(&db.admin)
        .await?;
    let attempt = async {
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&db.admin)
            .await?;
        // A writing probe can race configuration reload; keep it running until PG
        // actually reports SyncRep, which occurs after the local WAL commit.
        let probe = wal_probe(&db.admin, probe_sql);
        let exercise = async {
            waiting(&db.admin, probe_sql, &db.tls.params().username).await?;
            let interrupt = async {
                let pid = waiting(&db.admin, "COMMIT", "proof_writer").await?;
                let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
                    .bind(pid)
                    .fetch_one(&db.admin)
                    .await?;
                ensure!(killed, "commit backend still alive");
                anyhow::Ok(())
            };
            let (outcome, ()) = tokio::try_join!(async { anyhow::Ok(run.await) }, interrupt)?;
            anyhow::Ok(outcome)
        };
        tokio::select! {r=probe => {r?; anyhow::bail!("WAL probe stopped early")}, r=exercise=>r}
    }
    .await;
    sqlx::query("ALTER SYSTEM RESET synchronous_standby_names")
        .execute(&db.admin)
        .await?;
    sqlx::query("SELECT pg_reload_conf()")
        .execute(&db.admin)
        .await?;
    attempt
}

#[tokio::test]
async fn aborted_commit_retires_connection_and_retries_the_pending_fact() -> anyhow::Result<()> {
    prove(async |db, f| recover_interrupted_commit(db, f, Interrupt::Server).await).await
}

#[tokio::test]
async fn caller_cancellation_in_flight_returns_unknown_and_retires_the_lease() -> anyhow::Result<()>
{
    prove(async |db, f| recover_interrupted_commit(db, f, Interrupt::Caller).await).await
}

#[derive(Clone, Copy)]
enum Interrupt {
    Server,
    Caller,
}

async fn recover_interrupted_commit(
    db: &pg::Database,
    f: &Fixture,
    side: Interrupt,
) -> anyhow::Result<()> {
    use super::barrier;
    let caller = Context::new();
    let (pool, worker) = one_writer(db, f).await?;
    let fact = f.event(0, "retry")?;
    let mut blocker = barrier::hold_commit(&db.admin).await?;
    let holder = barrier::pid(&mut blocker).await?;
    let operation = caller.control();
    let (result, pid) = tokio::join!(
        worker.execute(None, &fact, &operation),
        interrupt_at_commit(&db.admin, holder, side, &caller)
    );
    let pid = pid?;
    confirm_unknown(result, side, &db.admin, pid).await?;
    barrier::wait_retired(&db.admin, pid).await?;
    let replacement: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await?;
    assert_ne!(replacement, pid);
    f.receipt("retry", None, false).await?;
    durable(&db.admin, None, &[], &[]).await?;
    blocker.rollback().await?;
    retry_pending(db, f, &worker, &fact).await?;
    pool.close().await;
    Ok(())
}

async fn one_writer(
    db: &pg::Database,
    f: &Fixture,
) -> anyhow::Result<(PgPool, PgProjection<Write>)> {
    let c = f.control();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*db.writer.connect_options()).clone())
        .await?;
    let store = PgStore::new(pool.clone(), &c).await?;
    let worker = store.projection(store.takeover(&f.scope, &DEFINITION, &c).await?, Write)?;
    Ok((pool, worker))
}

async fn retry_pending(
    db: &pg::Database,
    f: &Fixture,
    worker: &PgProjection<Write>,
    fact: &Event,
) -> anyhow::Result<()> {
    assert_eq!(
        worker.execute(None, fact, &f.control()).await?,
        ApplyOutcome::Applied
    );
    f.receipt("retry", Some(fact.position()), true).await?;
    durable(&db.admin, Some(0), &["retry"], &["retry"]).await?;
    Ok(())
}

async fn confirm_unknown(
    result: Result<ApplyOutcome, rss_projection::Error>,
    side: Interrupt,
    pool: &PgPool,
    pid: i32,
) -> anyhow::Result<()> {
    let error = result.err().context("cancelled COMMIT succeeded")?;
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    match side {
        Interrupt::Server => assert_eq!(error.diagnostic().map(|d| d.phase()), Some(Phase::Commit)),
        Interrupt::Caller => {
            // The host has already received CommitUnknown. End any orphaned server
            // statement while COMMIT is still blocked, making the recovery state deterministic.
            cancel_backend(pool, pid).await?;
        }
    }
    Ok(())
}

async fn interrupt_at_commit(
    pool: &PgPool,
    holder: i32,
    side: Interrupt,
    caller: &Context,
) -> anyhow::Result<i32> {
    let pid = super::barrier::waiting(pool, holder, Some("COMMIT")).await?;
    match side {
        Interrupt::Server => ensure!(cancel_backend(pool, pid).await?, "COMMIT already ended"),
        Interrupt::Caller => caller.cancel(),
    }
    Ok(pid)
}

async fn cancel_backend(pool: &PgPool, pid: i32) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar("SELECT pg_cancel_backend($1)")
        .bind(pid)
        .fetch_one(pool)
        .await?)
}
