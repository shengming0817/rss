use super::*;
#[tokio::test]
async fn dense_raw_and_sparse_buckets_respect_page_and_fold_budgets() -> anyhow::Result<()> {
    let mut caps = limits()?;
    caps.max_points = NonZeroU32::new(5000).ok_or(Error::InvalidInput)?;
    caps.max_bytes = NonZeroU32::new(16 << 20).ok_or(Error::InvalidInput)?;
    let f = Fixture::open("pg-ts-density", StorageProfile::PostgreSQL, caps).await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    for start in (0..4096).step_by(128) {
        let points = (start..start + 128)
            .map(|i| sample(&d, &format!("p{i}"), 1, i))
            .collect::<anyhow::Result<Vec<_>>>()?;
        confirmed(f.write(&batch(&format!("b{start}"), points)?).await?)?;
    }
    let sp = spec(&d, 10)?;
    let page = aggregate(&f.store, sp.clone(), 0, 100).await?;
    assert_eq!(page.buckets.len(), 10);
    assert_eq!(page.buckets[0].valid_samples, 4096);
    assert!(page.buckets[1..].iter().all(|b| b.valid_samples == 0));
    complete(
        &f.store,
        plan(
            "fold",
            MaintenanceAction::Recompute {
                spec: sp.clone(),
                window: window(0, 10)?,
            },
            256,
        )?,
    )
    .await?;
    let cached = aggregate(&f.store, sp, 0, 10).await?;
    assert_eq!(cached.refreshed_through, Some(Timestamp::new(10)?));
    for result in [cached, page] {
        assert!(
            matches!(result.buckets[0].value, AggregateValue::Mean {sum: Sum::U128(8_386_560), count} if count.get()==4096)
        );
    }
    Ok(())
}
