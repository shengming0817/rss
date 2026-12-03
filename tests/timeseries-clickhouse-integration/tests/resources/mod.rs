use super::*;
#[tokio::test]
async fn one_small_write_passes_a_blocked_full_width_read() -> anyhow::Result<()> {
    prove("ch-fair", async |f| {
        let proxy = Relay::new(f.ch).await?;
        let mut caps = limits()?;
        caps.operation_permits = NonZeroU32::new(8).ok_or(Error::Invariant)?;
        caps.query_threads = caps.operation_permits;
        caps.max_in_flight = NonZeroU32::new(2).ok_or(Error::Invariant)?;
        let store = proxy.store(f.pool(3).await?, caps).await?;
        let other = bind(&store.owner, OTHER, "ch_other").await?;
        let a = definition(TENANT)?;
        let b = definition(OTHER)?;
        register(&store, &a).await?;
        register(&other, &b).await?;
        let q = read_request(&b, 1)?;
        let mut held_gate = proxy.gate(Point::RawInsert, Stage::After).await;
        let mut held=Box::pin(write(&store, stream_batch(&a, "left", "held", 1)?));
        tokio::select! { result=&mut held=>anyhow::bail!("held write finished: {result:?}"), ready=held_gate.wait()=>ready?, }
        let mut wide=Box::pin(other.query(&q, None, deadline()?));
        tokio::select! {biased; _=&mut wide=>anyhow::bail!("wide read skipped its capacity wait"), ()=std::future::ready(())=>{} }
        confirmed(write(&other, stream_batch(&b, "right", "bypass", 1)?).await?)?;
        let mut late=Box::pin(write(&other, stream_batch(&b, "third", "late", 2)?));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut late)
                .await
                .is_err()
        );
        held_gate.release();
        confirmed(held.await?)?;
        let mut read_gate = proxy.gate(Point::Page, Stage::After).await;
        tokio::select! { result=&mut late=>anyhow::bail!("second bypass: {result:?}"), _=&mut wide=>anyhow::bail!("read missed gate"),ready=read_gate.wait()=>ready?, }

        read_gate.release();
        assert_eq!(wide.await?.rows.len(), 1);
        confirmed(late.await?)?;
        let mut last_gate=proxy.gate(Point::RawInsert,Stage::After).await;
        let mut admitted=Box::pin(write(&other,stream_batch(&b,"last","retiring",3)?));
        tokio::select!{r=&mut admitted=>anyhow::bail!("last write missed response: {r:?}"),r=last_gate.wait()=>r?}
        {
            let retiring=other.retire(deadline()?);
            tokio::pin!(retiring);
            tokio::select!{biased; r=&mut retiring=>anyhow::bail!("retire did not drain: {r:?}"),()=std::future::ready(())=>{}}
        }
        assert!(matches!(other.query(&q,None,deadline()?).await,Err(Error::Unavailable)));
        last_gate.release();
        confirmed(admitted.await?)?;
        other.retire(deadline()?).await?;
        assert_eq!(
            store
                .query(&read_request(&a, 1)?, None, deadline()?)
                .await?
                .rows
                .len(),
            1
        );
        Ok(())
    })
    .await
}
#[tokio::test]
async fn public_read_keeps_one_deadline_across_owner_queue_and_network() -> anyhow::Result<()> {
    prove("ch-queue-network-deadline", async |f| {
        let proxy = Relay::new(f.ch).await?;
        let mut caps = limits()?;
        caps.max_in_flight = NonZeroU32::MIN;
        let store = proxy.store(f.pool(3).await?, caps).await?;
        let d = definition(TENANT)?;
        register(&store, &d).await?;
        let q = read_request(&d, 1)?;
        let mut held_gate = proxy.gate(Point::RawInsert, Stage::After).await;
        let mut writing=Box::pin(write(&store, batch("held", vec![sample(&d, "held", 10, 1)?])?));
        tokio::select! { _=&mut writing=>anyhow::bail!("write missed gate"), r=held_gate.wait()=>r?, }
        let end = Deadline::from_timeout(&Timer, Duration::from_secs(3))?;
        let mut reading=Box::pin(store.query(&q, None, end));
        tokio::select! { biased; _=&mut reading=>anyhow::bail!("read skipped owner queue"), ()=std::future::ready(())=>{} }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut read_gate = proxy.gate(Point::Page, Stage::After).await;
        held_gate.release();
        confirmed(writing.await?)?;
        tokio::select! { _=&mut reading=>anyhow::bail!("read missed network gate"), r=read_gate.wait()=>r?, }
        // A restarted three-second budget would exceed this two-second guard.
        let result = tokio::time::timeout(Duration::from_secs(2), &mut reading).await?;
        assert!(matches!(result, Err(Error::Deadline)));
        read_gate.release();
        assert_eq!(store.query(&q, None, deadline()?).await?.rows.len(), 1);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelled_owner_close_rejects_new_work_and_finishes_draining() -> anyhow::Result<()> {
    prove("ch-close", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let relay = Relay::new(f.ch).await?;
        let pool = f.pool(2).await?;
        let mut caps = limits()?;
        caps.max_in_flight = NonZeroU32::MIN;
        caps.max_waiters = 1;
        let store = relay.store(pool.clone(), caps).await?;
        let tenant = bind(&store.owner, OTHER, "ch_other").await?;
        let request = read_request(&definition(OTHER)?, 1)?;
        let mut gate = relay.gate(Point::RawInsert, Stage::After).await;
        let batch = stream_batch(&d, "source", "closing", 1)?;
        let mut writing = Box::pin(write(&store, batch.clone()));
        tokio::select! {
            result = &mut writing => anyhow::bail!("write escaped response gate: {result:?}"),
            arrived = gate.wait() => arrived?,
        }

        let (entered, queued) = tokio::sync::oneshot::channel();
        let mut readers = tokio::task::JoinSet::new();
        readers.spawn(async move {
            let mut read = Box::pin(tenant.query(&request, None, deadline()?));
            tokio::select! {
                biased;
                result = &mut read => anyhow::bail!("reader did not queue: {result:?}"),
                () = std::future::ready(()) => {}
            }
            entered.send(()).map_err(|_| anyhow::anyhow!("queue observer dropped"))?;
            anyhow::Ok(read.await)
        });
        queued.await?;
        // One admitted write and one queued reader fill this owner's two limits.
        let query = read_request(&d, 1)?;
        assert!(matches!(store.query(&query, None, deadline()?).await, Err(Error::Unavailable)));
        {
            let mut closing = Box::pin(store.owner.close(deadline()?));
            tokio::select! {
                biased;
                result = &mut closing => anyhow::bail!("close escaped the active write: {result:?}"),
                () = std::future::ready(()) => {}
            }
        }
        let woken = tokio::time::timeout(Duration::from_secs(2), readers.join_next()).await?
            .ok_or(Error::Invariant)???;
        assert!(matches!(woken, Err(Error::Unavailable)));
        assert!(!pool.is_closed());
        assert!(matches!(store.query(&query, None, deadline()?).await, Err(Error::Unavailable)));

        gate.release();
        confirmed(writing.await?)?;
        store.owner.close(deadline()?).await?;
        assert!(pool.is_closed());
        assert!(matches!(pool.acquire().await, Err(sqlx::Error::PoolClosed)));
        assert!(matches!(f.store.receipt(&authorized_receipt(&batch)?, deadline()?).await?, Lookup::Found(_)));
        Ok(())
    }).await
}
