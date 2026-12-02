use super::*;

#[tokio::test]
async fn lost_commit_ack_recovers_exact_receipt_on_new_connection() -> anyhow::Result<()> {
    let f = postgres("pg-ts-unknown").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let b = batch("original", vec![sample(&d, "a", 1, 77)?])?;
    // PostgreSQL 17 syncrep.c: SyncRep waits after local WAL commit. Terminating
    // precisely here suppresses the acknowledgement without undoing that commit.
    sqlx::query("CREATE TABLE public.ack_probe (n integer)")
        .execute(&f.admin)
        .await?;
    sqlx::query("ALTER SYSTEM SET synchronous_standby_names = 'missing_fixture_standby'")
        .execute(&f.admin)
        .await?;
    sqlx::query("SELECT pg_reload_conf()")
        .execute(&f.admin)
        .await?;
    let (finished, mut stop) = tokio::sync::oneshot::channel();
    // A committed WAL-writing probe establishes checkpointer readiness. SHOW
    // alone can see a new setting before the replication queue starts waiting.
    let probe = async {
        let mut lease = f.admin.acquire().await?;
        loop {
            sqlx::query("INSERT INTO public.ack_probe VALUES (1)")
                .execute(&mut *lease)
                .await?;
            if stop.try_recv().is_ok() {
                return anyhow::Ok(());
            }
            tokio::task::yield_now().await;
        }
    };
    let fault = async {
        f.pid_waiting("SyncRep", "INSERT INTO public.ack_probe%")
            .await?;
        let interrupt = async {
            let pid = f.pid_waiting("SyncRep", "COMMIT%").await?;
            let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
                .bind(pid)
                .fetch_one(&f.admin)
                .await?;
            anyhow::ensure!(terminated, "target commit backend did not terminate");
            finished
                .send(())
                .map_err(|_| anyhow::anyhow!("replication probe ended early"))?;
            sqlx::query("ALTER SYSTEM RESET synchronous_standby_names")
                .execute(&f.admin)
                .await?;
            sqlx::query("SELECT pg_reload_conf()")
                .execute(&f.admin)
                .await?;
            anyhow::Ok(())
        };
        let (out, ()) = tokio::try_join!(async { anyhow::Ok(f.write(&b).await?) }, interrupt)?;
        anyhow::Ok(out)
    };
    // The probe returns only after the shared replication wait has been cleared.
    let ((), out) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(probe, fault)
    })
    .await??;
    assert!(matches!(out, Outcome::Unknown));
    let reopened = f.reopen().await?;
    let q = Authorized::<ReceiptQuery>::verify(&authority(TENANT)?, receipt_query(&b)?)?;
    let Lookup::Found(receipt) = reopened.receipt(&q, deadline()?).await? else {
        anyhow::bail!("committed receipt missing")
    };
    let req = Authorized::<Batch>::verify(&authority(TENANT)?, b)?;
    let Outcome::Replay(replayed) = reopened.write(&req, deadline()?).await? else {
        anyhow::bail!("batch admitted twice")
    };
    assert_same_receipt(&receipt, &replayed);
    assert_eq!(
        (
            receipt.new_samples(),
            receipt.replayed_samples(),
            f.count().await?
        ),
        (1, 0, 1)
    );
    Ok(())
}

#[tokio::test]
async fn deadline_crossed_during_admission_cannot_commit_the_waiting_write() -> anyhow::Result<()> {
    use rss_request_context::Clock;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Shift(Arc<AtomicBool>);
    impl Clock for Shift {
        fn now(&self) -> std::time::Instant {
            Timer.now() + Duration::from_secs(if self.0.load(Ordering::SeqCst) { 60 } else { 0 })
        }
    }
    let f = postgres("pg-ts-expired-transaction").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let shifted = Arc::new(AtomicBool::new(false));
    let store = PgStore::new(
        f.profile.clone(),
        StoreConnections::Runtime(f.pool.clone()),
        Shift(shifted.clone()),
        limits()?,
        CursorKey::new([17; 32]),
        deadline()?,
    )
    .await?;
    let mut gate = f.admin.begin().await?;
    sqlx::query("SELECT 1 FROM rss_timeseries.definitions FOR UPDATE")
        .execute(&mut *gate)
        .await?;
    let b = batch("waiting", vec![sample(&d, "deadline", 1, 2)?])?;
    let request = Authorized::<Batch>::verify(&authority(TENANT)?, b.clone())?;
    let release = async {
        f.pid_waiting("transactionid", "%admit_batch%").await?;
        shifted.store(true, Ordering::SeqCst);
        gate.commit().await?;
        anyhow::Ok(())
    };
    let (result, ()) = tokio::try_join!(
        async { anyhow::Ok(store.write(&request, deadline()?).await?) },
        release
    )?;
    assert!(matches!(result, Outcome::Unknown));
    // Retrying behind the same stream lock observes the durable result after quarantine.
    assert!(matches!(f.write(&b).await?, Outcome::Accepted(r) if r.new_samples()==1));
    assert_eq!(f.count().await?, 1);
    Ok(())
}
