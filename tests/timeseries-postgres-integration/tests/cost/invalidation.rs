use super::*;
async fn invalidate(f: &Fixture, d: &Definition) -> anyhow::Result<i64> {
    let s = sample(d, "late", 2, 1)?;
    let b = batch("one-change", vec![s.clone()])?;
    let mut tx = f.pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(TENANT)
        .execute(&mut *tx)
        .await?;
    let mut payload = Vec::new();
    let sd = s.append_canonical(&mut payload)?;
    let mut definition = Vec::new();
    let dd = d.append_canonical(&mut definition)?;
    let query = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT * FROM rss_timeseries.admit_batch($1::text::uuid,'metrics','sensor','generation','one-change',$2,ARRAY[$3::bytea],ARRAY[$4::bytea],ARRAY[$5::bytea],ARRAY[$6::bytea],ARRAY[$7::bytea],60000000)";
    let plan: sqlx::types::JsonValue = sqlx::query_scalar(query)
        .bind(TENANT)
        .bind(b.digest()?.as_bytes().as_slice())
        .bind(payload)
        .bind(sd.as_bytes().as_slice())
        .bind(s.input().series.digest()?.as_bytes().as_slice())
        .bind(definition)
        .bind(dd.as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await?;
    let dirty: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.summaries WHERE dirty")
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(dirty, 1);
    tx.rollback().await?;
    blocks(&plan)
}
#[tokio::test]
async fn one_new_point_does_bounded_work_among_unrelated_summary_ranges() -> anyhow::Result<()> {
    let f = postgres("pg-ts-summary-cost").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    confirmed(
        f.write(&batch("seed", vec![sample(&d, "s", 1, 1)?])?)
            .await?,
    )?;
    complete(
        &f.store,
        plan(
            "seed",
            MaintenanceAction::Recompute {
                spec: spec(&d, 10)?,
                window: window(0, 10)?,
            },
            1,
        )?,
    )
    .await?;
    // This valid second resolution has a long span but never covers the late point.
    complete(
        &f.store,
        plan(
            "wide",
            MaintenanceAction::Recompute {
                spec: spec(&d, 100_000)?,
                window: window(100_000, 200_000)?,
            },
            1,
        )?,
    )
    .await?;
    let mut measures = Vec::new();
    for (lo, hi) in [(1, 100), (101, 10000)] {
        sqlx::query("INSERT INTO rss_timeseries.summaries SELECT tenant_id,namespace,spec_digest,semantics,source,generation,series_digest,subject,resource,key,i*10,i*10+10,int8range(i*10,i*10+10,'[)'),i*10,false,false,data FROM rss_timeseries.summaries CROSS JOIN generate_series($1::bigint,$2::bigint)i WHERE lo=0").bind(i64::from(lo)).bind(i64::from(hi)).execute(&f.admin).await?;
        sqlx::query("ANALYZE rss_timeseries.summaries")
            .execute(&f.admin)
            .await?;
        invalidate(&f, &d).await?;
        measures.push(invalidate(&f, &d).await?);
    }
    eprintln!("invalidation shared buffers, 100/10000 unrelated: {measures:?}");
    assert!(
        measures[1] <= measures[0] * 4 + 64,
        "invalidation scanned unrelated ranges: {measures:?}"
    );
    Ok(())
}
