use super::*;
#[tokio::test]
async fn lost_successful_insert_ack_recovers_the_original_identity() -> anyhow::Result<()> {
    prove("ch-ack", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let relay = Relay::new(f.ch).await?;
        let store = relay.store(f.pool(2).await?, limits()?).await?;
        let b = stream_batch(&d, "source", "ack", 1)?;
        let mut gate = relay.gate(Point::RawInsert, Stage::LoseAck).await;
        let writing = write(&store, b.clone());
        tokio::pin!(writing);
        tokio::select! {r=&mut writing=>anyhow::bail!("INSERT missed gate: {r:?}"),r=gate.wait()=>r?}
        drop(gate.release());
        assert!(matches!(writing.await?, Outcome::Unknown));
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw").await?.trim(),
            "1"
        );
        let q = authorized_receipt(&b)?;
        let reopened = f.reopen().await?;
        assert!(matches!(
            reopened.receipt(&q, deadline()?).await?,
            Lookup::NotVisible
        ));
        assert!(matches!(
            reopened
                .recover(&d.spec().scope, &authority(OTHER)?, deadline()?)
                .await,
            Err(Error::Unauthorized)
        ));
        let receipt = confirmed(
            reopened
                .recover(&d.spec().scope, &authority(TENANT)?, deadline()?)
                .await?,
        )?
        .ok_or(Error::Invariant)?;
        let Outcome::Replay(replay) = f.write(&b).await? else {
            anyhow::bail!("original did not replay")
        };
        same_receipt(&receipt, &replay);
        assert_eq!(receipt.identity().digest, b.digest()?);
        assert_eq!(f.read(&d).await?.rows.len(), 1);
        Ok(())
    })
    .await
}
