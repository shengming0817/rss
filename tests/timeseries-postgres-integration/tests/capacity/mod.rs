use super::*;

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
