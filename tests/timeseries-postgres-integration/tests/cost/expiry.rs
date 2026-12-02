use super::*;
async fn expiry(f: &Fixture) -> anyhow::Result<i64> {
    let mut tx = f.pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(TENANT)
        .execute(&mut *tx)
        .await?;
    let plan:sqlx::types::JsonValue=sqlx::query_scalar("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT rss_timeseries.expire_receipts($1::text::uuid,'metrics','sensor','generation',3,16)").bind(TENANT).fetch_one(&mut *tx).await?;
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_timeseries.batches WHERE NOT expired AND received_at=1",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(remaining, 16);
    tx.rollback().await?;
    blocks(&plan)
}
#[tokio::test]
async fn expiry_visits_bounded_buffers_with_fixed_live_candidates() -> anyhow::Result<()> {
    let f = postgres("pg-ts-expiry-cost").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    confirmed(
        f.write(&batch("seed", vec![sample(&d, "s", 1, 5)?])?)
            .await?,
    )?;
    sqlx::query("INSERT INTO rss_timeseries.batches SELECT tenant_id,namespace,source,generation,'live'||i,digest,1,1,0,2,false FROM rss_timeseries.batches CROSS JOIN generate_series(1,32)i WHERE batch_id='seed'").execute(&f.admin).await?;
    let mut measures = Vec::new();
    for (lo, hi) in [(1, 100), (101, 50000)] {
        sqlx::query("INSERT INTO rss_timeseries.batches SELECT tenant_id,namespace,source,generation,'expired'||i,digest,1,1,0,2,true FROM rss_timeseries.batches CROSS JOIN generate_series($1::integer,$2::integer)i WHERE batch_id='seed'").bind(lo).bind(hi).execute(&f.admin).await?;
        sqlx::query("ANALYZE rss_timeseries.batches")
            .execute(&f.admin)
            .await?;
        expiry(&f).await?;
        measures.push(expiry(&f).await?);
    }
    eprintln!("expiry shared buffers, 100/50000 expired: {measures:?}");
    // 500x background growth may add index levels and change update locality.
    assert!(
        measures[1] <= measures[0] * 4 + 64,
        "expiry scanned unrelated history: {measures:?}"
    );
    Ok(())
}
