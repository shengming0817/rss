use super::*;

async fn pending<F: Future>(mut future: std::pin::Pin<&mut F>) -> anyhow::Result<()> {
    tokio::select! { biased;
        _=&mut future => anyhow::bail!("write settled before the expected phase"),
        ()=std::future::ready(())=>Ok(()),
    }
}

#[tokio::test]
async fn interrupted_encoding_releases_capacity_before_begin() -> anyhow::Result<()> {
    let f = Fixture::new("ts-prepare-encoding").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let auth = authority(TENANT)?;
    let full = f.store.available_preparation();
    for (name, expire) in [("cancel", false), ("expire", true)] {
        let samples = (0..96)
            .map(|i| sample(&d, &format!("{name}-{i}"), i, i as u64))
            .collect::<anyhow::Result<_>>()?;
        let req = Authorized::<Batch>::verify(&auth, batch(name, samples)?)?;
        let [encoded, bound, begun] = f.store.preparation_phases();
        let mut write = Box::pin(f.store.write(
            &req,
            Deadline::from_timeout(&Timer, Duration::from_secs(2))?,
        ));
        pending(write.as_mut()).await?;
        assert_eq!(f.store.preparation_phases(), [encoded + 1, bound, begun]);
        if expire {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(3)).await;
            assert_eq!(write.await.err(), Some(Error::Deadline));
            tokio::time::resume();
        } else {
            drop(write);
        }
        assert_eq!(f.store.available_preparation(), full);
        let q = Authorized::<ReceiptQuery>::verify(&auth, receipt_query(req.request())?)?;
        assert!(matches!(
            f.store.receipt(&q, deadline()?).await?,
            Lookup::NotVisible
        ));
        assert!(matches!(
            f.store.write(&req, deadline()?).await?,
            Outcome::Accepted(_)
        ));
    }
    assert_eq!(f.count().await?, 192);
    Ok(())
}

#[tokio::test]
async fn byte_limit_applies_with_free_slots_and_close_wakes_waiters() -> anyhow::Result<()> {
    let f = Fixture::new("ts-prepare-weight").await?;
    let d = definition(TENANT)?;
    let mut small = limits()?;
    small.max_prepare_bytes =
        NonZeroU32::new(Limits::MIN_PREPARE_BYTES - 1).ok_or(Error::InvalidInput)?;
    assert!(matches!(
        PgStore::new(
            f.profile.clone(),
            rss_timeseries_postgres::StoreConnections::Runtime(f.pool.clone()),
            Timer,
            small,
            CursorKey::new([23; 32]),
            deadline()?
        )
        .await,
        Err(Error::InvalidInput)
    ));
    let full = f.store.available_preparation();
    let borrower = f.pool.acquire().await?;
    let items = super::prepare_measure::items(&d, 0, Batch::MAX_SAMPLES, false)?;
    let req = Authorized::<Batch>::verify(&authority(TENANT)?, batch("large", items)?)?;
    let mut first = Box::pin(f.store.write(&req, deadline()?));
    pending(first.as_mut()).await?;
    let one = f.store.available_preparation();
    assert!(one.0 > 0 && one.1 < full.1 / 2);
    let phases = f.store.preparation_phases();
    let mut second = Box::pin(f.store.write(&req, deadline()?));
    pending(second.as_mut()).await?;
    assert_eq!(f.store.available_preparation(), one);
    assert_eq!(f.store.preparation_phases(), phases);
    let mut closing = Box::pin(f.store.close(deadline()?));
    pending(closing.as_mut()).await?;
    assert_eq!(second.await.err(), Some(Error::Unavailable));
    drop(first);
    drop(borrower);
    closing.await?;
    assert_eq!(f.store.available_preparation(), full);
    assert_eq!(f.count().await?, 0);
    Ok(())
}

#[tokio::test]
async fn logical_clock_landing_exactly_on_cutoff_rejects_before_begin() -> anyhow::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };

    // Each read advances the logical clock by one second. The wall watchdog stays live.
    #[derive(Clone)]
    struct TickClock(Instant, Arc<AtomicU32>);
    impl Clock for TickClock {
        fn now(&self) -> Instant {
            self.0 + Duration::from_secs(self.1.fetch_add(1, Ordering::Relaxed).into())
        }
    }
    let f = Fixture::new("ts-exact-cutoff").await?;
    let clock = TickClock(Timer.now(), Default::default());
    let next_cutoff = || {
        Deadline::at(clock.0 + Duration::from_secs(u64::from(clock.1.load(Ordering::Relaxed)) + 1))
    };
    let later = Deadline::at(clock.0 + Duration::from_secs(600));
    let mut caps = limits()?;
    caps.max_prepare_batches = NonZeroU32::MIN;
    caps.max_prepare_waiters = 0;
    let store = PgStore::new(
        f.profile.clone(),
        rss_timeseries_postgres::StoreConnections::Runtime(f.pool.clone()),
        clock.clone(),
        caps,
        CursorKey::new([23; 32]),
        later,
    )
    .await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let req = Authorized::<Batch>::verify(
        &authority(TENANT)?,
        batch("cutoff", vec![sample(&d, "cutoff", 1, 1)?])?,
    )?;
    assert_eq!(
        store.write(&req, next_cutoff()).await.err(),
        Some(Error::Deadline)
    );
    assert_eq!(store.preparation_phases(), [0, 0, 0]);
    let full = store.available_preparation();
    let samples = (0..64)
        .map(|i| sample(&d, &format!("held-{i}"), i, 1))
        .collect::<anyhow::Result<_>>()?;
    let batch = Authorized::<Batch>::verify(&authority(TENANT)?, batch("holder", samples)?)?;
    let mut holder = Box::pin(store.write(&batch, later));
    pending(holder.as_mut()).await?;
    let phases = store.preparation_phases();
    assert_eq!(
        store.write(&req, later).await.err(),
        Some(Error::Overloaded)
    );
    assert_eq!(
        store.write(&req, next_cutoff()).await.err(),
        Some(Error::Deadline)
    );
    assert_eq!(store.preparation_phases(), phases);
    drop(holder);
    assert_eq!(store.available_preparation(), full);
    assert_eq!(f.count().await?, 0);
    Ok(())
}

fn single_write(d: &Definition, name: &str) -> anyhow::Result<Authorized<Batch>> {
    let b = batch(name, vec![sample(d, name, 1, 1)?])?;
    Ok(Authorized::<Batch>::verify(&authority(TENANT)?, b)?)
}

async fn expire_waiter(f: &Fixture, queued: &Authorized<Batch>) -> anyhow::Result<()> {
    let mut expiring = Box::pin(f.store.write(
        queued,
        Deadline::from_timeout(&Timer, Duration::from_secs(1))?,
    ));
    pending(expiring.as_mut()).await?;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(expiring.await.err(), Some(Error::Deadline));
    tokio::time::resume();
    Ok(())
}

async fn saturate_and_drain(
    f: &Fixture,
    d: &Definition,
    cancelled: &Authorized<Batch>,
    rejected: [&Authorized<Batch>; 2],
) -> anyhow::Result<()> {
    let full = f.store.available_preparation();
    let cutoff = deadline()?;
    let queued = single_write(d, "queued")?;
    let occupied = f.occupy_runtime_pool().await?;
    let mut active = Box::pin(f.store.write(cancelled, cutoff));
    let mut waiting = Box::pin(f.store.write(&queued, cutoff));
    pending(active.as_mut()).await?;
    let phases = f.store.preparation_phases();
    expire_waiter(f, &queued).await?;
    // The same request can now occupy the only waiting place, before any encoding.
    pending(waiting.as_mut()).await?;
    for req in rejected {
        assert_eq!(
            f.store.write(req, cutoff).await.err(),
            Some(Error::Overloaded)
        );
    }
    assert_eq!(f.store.preparation_phases(), phases);
    assert_eq!(f.count().await?, 1);
    drop(active);
    drop(occupied);
    assert!(matches!(waiting.await?, Outcome::Accepted(_)));
    assert_eq!(f.store.available_preparation(), full);
    Ok(())
}

#[tokio::test]
async fn postgres_overload_and_recovery() -> anyhow::Result<()> {
    let mut caps = limits()?;
    caps.max_prepare_batches = NonZeroU32::MIN;
    caps.max_prepare_waiters = 1;
    let f = Fixture::with_limits(
        "ts-pg-queue",
        rss_timeseries_postgres::StorageProfile::PostgreSQL,
        caps,
    )
    .await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let original = single_write(&d, "unknown")?;
    let fresh = single_write(&d, "fresh")?;
    f.store.inject_next_fault(Fault::CommitAckLost);
    assert!(matches!(
        f.store.write(&original, deadline()?).await?,
        Outcome::Unknown
    ));
    let cancelled = single_write(&d, "cancelled")?;
    saturate_and_drain(&f, &d, &cancelled, [&original, &fresh]).await?;
    f.check_original_replay(original.request()).await?;
    for first_write in [&cancelled, &fresh] {
        check_first_write(&f, first_write).await?;
    }
    assert_eq!(f.count().await?, 4);
    Ok(())
}

async fn check_first_write(f: &Fixture, req: &Authorized<Batch>) -> anyhow::Result<()> {
    let q = Authorized::<ReceiptQuery>::verify(&authority(TENANT)?, receipt_query(req.request())?)?;
    assert!(matches!(
        f.store.receipt(&q, deadline()?).await?,
        Lookup::NotVisible
    ));
    assert!(matches!(
        f.store.write(req, deadline()?).await?,
        Outcome::Accepted(_)
    ));
    Ok(())
}
