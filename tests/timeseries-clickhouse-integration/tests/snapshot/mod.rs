use super::*;
#[tokio::test]
async fn slow_raw_page_releases_its_only_pg_connection_and_keeps_its_ceiling() -> anyhow::Result<()>
{
    prove("ch-slow-page", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        confirmed(
            f.write(&batch(
                "seed",
                vec![sample(&d, "a", 10, 1)?, sample(&d, "b", 30, 2)?],
            )?)
            .await?,
        )?;
        let relay = Relay::new(f.ch).await?;
        let store = relay.store(f.pool(1).await?, limits()?).await?;
        let q = read_request(&d, 1)?;
        let mut gate = relay.gate(Point::Page, Stage::After).await;
        let reading = store.query(&q, None, deadline()?);
        tokio::pin!(reading);
        tokio::select! {r=&mut reading=>anyhow::bail!("page missed barrier: {r:?}"),r=gate.wait()=>r?}
        confirmed(write(&store, stream_batch(&d, "other", "between", 20)?).await?)?;
        drop(gate.release());
        let first = reading.await?;
        assert_eq!(first.rows[0].sample.input().id, id("a")?);
        let cursor = first.next.ok_or(Error::Invariant)?;
        let last = store.query(&q, Some(&cursor), deadline()?).await?;
        assert_eq!(last.rows[0].sample.input().id, id("b")?);
        assert!(last.next.is_none());
        assert_eq!(f.read(&d).await?.rows.len(), 3);
        Ok(())
    })
    .await
}
#[tokio::test]
async fn two_reference_replacements_exhaust_the_bounded_retry_without_moving_the_prefix()
-> anyhow::Result<()> {
    prove("ch-ref-churn", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let b = batch(
            "seed",
            vec![sample(&d, "a", 10, 1)?, sample(&d, "b", 110, 2)?],
        )?;
        confirmed(f.write(&b).await?)?;
        let all = count_query(&b, 200, 2)?;
        recompute(&f, "cache", &all).await?;
        let q = count_query(&b, 200, 1)?;
        let cursor = first_cursor(&f, &q).await?;
        let proxy = Relay::new(f.ch).await?;
        let store = proxy.store(f.pool(2).await?, limits()?).await?;
        for (label, after, expected) in [
            ("first", None, Error::Unavailable),
            ("next", Some(&cursor), Error::SnapshotInvalidated),
        ] {
            let reading = store.aggregate(&q, after, deadline()?);
            tokio::pin!(reading);
            let mut gate = Some(proxy.gate(Point::Page, Stage::After).await);
            for turn in 0..2 {
                tokio::select! { _=&mut reading=>anyhow::bail!("read finished before replacement"), r=gate.as_mut().ok_or(Error::Invariant)?.wait()=>r?, }
                recompute(&f, &format!("{label}-{turn}"), &all).await?;
                let held = gate.take().ok_or(Error::Invariant)?;
                if turn == 0 {
                    gate = Some(proxy.gate(Point::Page, Stage::After).await);
                }
                drop(held.release());
            }
            assert!(matches!(reading.await,Err(e) if e==expected));
        }
        Ok(())
    })
    .await
}
