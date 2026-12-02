use super::*;

#[tokio::test]
async fn only_a_contiguous_verified_prefix_is_visible() -> anyhow::Result<()> {
    prove("ch-prefix", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let relay = Relay::new(f.ch).await?;
        let store = relay.store(f.pool(3).await?, limits()?).await?;
        let head = stream_batch(&d, "first", "head", 1)?;
        let next = stream_batch(&d, "second", "next", 2)?;
        let mut gate = relay.gate(Point::RawInsert, Stage::After).await;
        let writing = write(&store, head.clone());
        tokio::pin!(writing);
        tokio::select! {r=&mut writing=>anyhow::bail!("head finished before barrier: {r:?}"),r=gate.wait()=>r?}
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw WHERE revision=1")
                .await?
                .trim(),
            "1"
        );
        assert!(matches!(f.write(&next).await?, Outcome::Unknown));
        let q = authorized_receipt(&next)?;
        assert_eq!(
            f.store.progress(&q, deadline()?).await?,
            ProjectionProgress::Verified
        );
        assert!(matches!(
            f.store.receipt(&q, deadline()?).await?,
            Lookup::NotVisible
        ));
        assert!(f.read(&d).await?.rows.is_empty());
        assert!(matches!(f.maintain("while-pending",MaintenanceAction::CloseStream{stream:next.stream().clone()}).await?,
            MaintenanceProgress::Blocked{reason:MaintenanceBlock::PendingWrite}));
        drop(gate.release());
        confirmed(writing.await?)?;
        let Lookup::Found(receipt) = f.store.receipt(&q, deadline()?).await? else {
            anyhow::bail!("successor missing")
        };
        let Outcome::Replay(replay) = f.write(&next).await? else {
            anyhow::bail!("successor admitted twice")
        };
        same_receipt(&receipt, &replay);
        assert_eq!(f.read(&d).await?.rows.len(), 2);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn extra_physical_row_prevents_publication_after_merge() -> anyhow::Result<()> {
    prove("ch-revision", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let relay = Relay::new(f.ch).await?;
        let store = relay.store(f.pool(2).await?, limits()?).await?;
        let b = stream_batch(&d, "source", "original", 1)?;
        let mut gate = relay.gate(Point::RawInsert, Stage::After).await;
        let writing = write(&store, b.clone());
        tokio::pin!(writing);
        tokio::select! {r=&mut writing=>anyhow::bail!("INSERT missed gate: {r:?}"),r=gate.wait()=>r?}
        f.ch.sql("INSERT INTO rss_ts_ch.raw SELECT * REPLACE ('extra' AS sample_id) FROM rss_ts_ch.raw WHERE sample_id='original'; OPTIMIZE TABLE rss_ts_ch.raw FINAL").await?;
        drop(gate.release());
        assert!(matches!(writing.await?, Outcome::Unknown));
        let q = authorized_receipt(&b)?;
        assert_eq!(
            store.progress(&q, deadline()?).await?,
            ProjectionProgress::Prepared
        );
        assert!(matches!(
            store.receipt(&q, deadline()?).await?,
            Lookup::NotVisible
        ));
        assert!(f.read(&d).await?.rows.is_empty());
        Ok(())
    })
    .await
}
