use super::*;
// The fixture's single runtime connection owns these server-side counters.
async fn executed(pool: &PgPool) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT coalesce(sum(custom_plans+generic_plans),0)::bigint FROM pg_prepared_statements WHERE position('pg_prepared_statements' in statement)=0").fetch_one(pool).await?)
}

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
    let before = executed(&f.pool).await?;
    let dense = aggregate(&f.store, sp.clone(), 0, 10).await?;
    let between = executed(&f.pool).await?;
    let page = aggregate(&f.store, sp.clone(), 0, 640).await?;
    let after = executed(&f.pool).await?;
    let (one, sparse) = (between - before, after - between);
    eprintln!("provider statements for 4096 points in 1/64 buckets: {one}/{sparse}");
    assert!(
        one > 0 && one < 128 && sparse <= one + 32,
        "per-point or per-empty-bucket queries: {one}/{sparse}"
    );
    assert_eq!(dense.buckets[0].valid_samples, 4096);
    assert_eq!(page.buckets.len(), 64);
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
    // A tight host budget must reject the oversized stored body before trying to decode it.
    sqlx::query("UPDATE rss_timeseries.summaries SET dirty=true")
        .execute(&f.admin)
        .await?;
    sqlx::query(
        "UPDATE rss_timeseries.samples SET raw=repeat('x',3145728)::bytea WHERE sample_id='p0'",
    )
    .execute(&f.admin)
    .await?;
    let tight = f.reopen_with_limits(limits()?).await?;
    let Err(err) = aggregate(&tight, spec(&d, 10)?, 0, 10).await else {
        anyhow::bail!("oversized body exceeded the requested read budget");
    };
    assert_eq!(err.downcast_ref::<Error>(), Some(&Error::BudgetExceeded));
    Ok(())
}
