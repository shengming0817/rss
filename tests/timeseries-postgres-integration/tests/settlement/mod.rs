use super::*;

#[tokio::test]
async fn lost_commit_ack_recovers_exact_receipt_on_new_connection() -> anyhow::Result<()> {
    let f = postgres("pg-ts-unknown").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let b = batch("original", vec![sample(&d, "a", 1, 77)?])?;
    // PostgreSQL 17 syncrep.c: SyncRep waits after local WAL commit. Terminating
    // precisely here suppresses the acknowledgement without undoing that commit.
    sqlx::query("ALTER SYSTEM SET synchronous_standby_names = 'missing_fixture_standby'")
        .execute(&f.admin)
        .await?;
    sqlx::query("SELECT pg_reload_conf()")
        .execute(&f.admin)
        .await?;
    let mut runtime = f.pool.acquire().await?;
    testkit::wait::await_try(Duration::from_secs(5), async || {
        let names: String = sqlx::query_scalar("SHOW synchronous_standby_names")
            .fetch_one(&mut *runtime)
            .await?;
        anyhow::Ok((names == "missing_fixture_standby").then_some(()))
    })
    .await?;
    drop(runtime);
    let interrupt = async {
        let pid = f.pid_waiting("SyncRep", "COMMIT%").await?;
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
            .bind(pid)
            .fetch_one(&f.admin)
            .await?;
        anyhow::ensure!(terminated, "target commit backend did not terminate");
        sqlx::query("ALTER SYSTEM RESET synchronous_standby_names")
            .execute(&f.admin)
            .await?;
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&f.admin)
            .await?;
        anyhow::Ok(())
    };
    let (out, ()) = tokio::try_join!(async { anyhow::Ok(f.write(&b).await?) }, interrupt)?;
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
async fn saturated_pool_rejects_before_persistence_then_drains() -> anyhow::Result<()> {
    let mut caps = limits()?;
    caps.max_prepare_batches = NonZeroU32::MIN;
    caps.max_prepare_waiters = 0;
    let f = Fixture::open("pg-ts-overload", StorageProfile::PostgreSQL, caps).await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let holder = batch("held", vec![sample(&d, "held", 2, 1)?])?;
    let next = batch("next", vec![sample(&d, "next", 3, 1)?])?;
    let lease = f.pool.acquire().await?;
    let mut active = Box::pin(f.write(&holder));
    tokio::select! {biased; result=&mut active=>anyhow::bail!("write passed held connection: {result:?}"),()=std::future::ready(())=>{}}
    assert_eq!(f.write(&next).await.err(), Some(Error::Overloaded));
    drop(active);
    drop(lease);
    assert_eq!(f.count().await?, 0);
    for b in [holder, next] {
        let q = Authorized::<ReceiptQuery>::verify(&authority(TENANT)?, receipt_query(&b)?)?;
        assert!(matches!(
            f.store.receipt(&q, deadline()?).await?,
            Lookup::NotVisible
        ));
        assert!(matches!(f.write(&b).await?,Outcome::Accepted(r) if r.new_samples()==1));
    }
    Ok(())
}
