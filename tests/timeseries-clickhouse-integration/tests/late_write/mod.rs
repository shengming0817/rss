use super::*;
#[tokio::test]
async fn dirty_revision_switches_cache_only_when_published_and_fold_resumes() -> anyhow::Result<()>
{
    prove("ch-dirty", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let seed = batch(
            "seed",
            vec![sample(&d, "one", 10, 3)?, sample(&d, "two", 15, 5)?],
        )?;
        confirmed(f.write(&seed).await?)?;
        let q = count_query(&seed, 100, 1)?;
        recompute(&f, "cache", &q).await?;
        let relay = Relay::new(f.ch).await?;
        let store = relay.store(f.pool(2).await?, limits()?).await?;
        let mut gate = relay.gate(Point::RawInsert, Stage::After).await;
        let head = write(&store, stream_batch(&d, "other", "gap", 300)?);
        tokio::pin!(head);
        tokio::select! {r=&mut head=>anyhow::bail!("missed head: {r:?}"),r=gate.wait()=>r?}
        let late = batch("late", vec![sample(&d, "late", 20, 7)?])?;
        assert!(matches!(f.write(&late).await?, Outcome::Unknown));
        assert_eq!(
            f.store
                .progress(&authorized_receipt(&late)?, deadline()?)
                .await?,
            ProjectionProgress::Verified
        );
        let dirty: i64 = sqlx::query_scalar("SELECT dirty_from FROM rss_ts_ch.summaries WHERE lo=0")
            .fetch_one(&f.admin)
            .await?;
        assert_eq!(dirty, 3);
        let old = f.store.aggregate(&q, None, deadline()?).await?;
        assert!(
            old.refreshed_through.is_some() && matches!(old.buckets[0].value, AggregateValue::Count(2))
        );
        drop(gate.release());
        confirmed(head.await?)?;
        let raw = f.store.aggregate(&q, None, deadline()?).await?;
        assert!(
            raw.refreshed_through.is_none() && matches!(raw.buckets[0].value, AggregateValue::Count(3))
        );
        let request = Authorized::<MaintenanceRequest>::verify(
            &authority(TENANT)?,
            MaintenanceRequest::new(
                id("repair")?,
                MaintenanceAction::Recompute {
                    spec: q.request().spec().clone(),
                    window: q.request().query().window(),
                },
                MaintenanceBudget {
                    rows: NonZeroU32::MIN,
                    buckets: NonZeroU32::MIN,
                },
            )?,
        )?;
        let MaintenanceProgress::More { mut next, .. } =
            confirmed(f.store.step(&request, None, deadline()?).await?)?
        else {
            anyhow::bail!("no durable fold")
        };
        let resumed = f.reopen().await?;
        for _ in 0..10 {
            match confirmed(resumed.step(&request, Some(&next), deadline()?).await?)? {
                MaintenanceProgress::More { next: n, .. } => next = n,
                MaintenanceProgress::Complete { .. } => {
                    let page = resumed.aggregate(&q, None, deadline()?).await?;
                    assert!(
                        page.refreshed_through.is_some()
                            && matches!(page.buckets[0].value, AggregateValue::Count(3))
                    );
                    let object: String = sqlx::query_scalar(
                        "SELECT object_id::text FROM rss_ts_ch.summaries WHERE dirty_from IS NULL",
                    )
                    .fetch_one(&f.admin)
                    .await?;
                    assert_eq!(
                        f.ch.sql(&format!(
                            "SELECT count() FROM rss_ts_ch.summaries FINAL WHERE object_id='{object}'"
                        ))
                        .await?
                        .trim(),
                        "1"
                    );
                    return Ok(());
                }
                p => anyhow::bail!("recompute blocked: {p:?}"),
            }
        }
        anyhow::bail!("fold did not complete")
    })
    .await
}
