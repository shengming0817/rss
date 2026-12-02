use super::*;
async fn invalidate(
    f: &Fixture,
    d: &Definition,
    batch: &Batch,
    expected: i64,
) -> anyhow::Result<i64> {
    let mut tx = f.pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(TENANT)
        .execute(&mut *tx)
        .await?;
    let mut payloads = Vec::new();
    let mut digests = Vec::new();
    let mut series = Vec::new();
    for sample in batch.samples() {
        let mut raw = Vec::new();
        digests.push(sample.append_canonical(&mut raw)?.as_bytes().to_vec());
        payloads.push(raw);
        series.push(sample.input().series.digest()?.as_bytes().to_vec());
    }
    let mut definition = Vec::new();
    let dd = d.append_canonical(&mut definition)?;
    let query = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT * FROM rss_timeseries.admit_batch($1::text::uuid,'metrics','sensor','generation','one-change',$2,$3::bytea[],$4::bytea[],$5::bytea[],ARRAY[$6::bytea],ARRAY[$7::bytea],60000000)";
    let plan: sqlx::types::JsonValue = sqlx::query_scalar(query)
        .bind(TENANT)
        .bind(batch.digest()?.as_bytes().as_slice())
        .bind(payloads)
        .bind(digests)
        .bind(series)
        .bind(definition)
        .bind(dd.as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await?;
    let dirty: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.summaries WHERE dirty")
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(dirty, expected);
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
    let point = batch("one-change", vec![sample(&d, "late", 2, 1)?])?;
    let mut measures = Vec::new();
    for (lo, hi) in [(1, 100), (101, 10000)] {
        sqlx::query("INSERT INTO rss_timeseries.summaries SELECT tenant_id,namespace,spec_digest,semantics,source,generation,series_digest,subject,resource,key,i*10,i*10+10,int8range(i*10,i*10+10,'[)'),i*10,false,false,data FROM rss_timeseries.summaries CROSS JOIN generate_series($1::bigint,$2::bigint)i WHERE lo=0").bind(i64::from(lo)).bind(i64::from(hi)).execute(&f.admin).await?;
        sqlx::query("ANALYZE rss_timeseries.summaries")
            .execute(&f.admin)
            .await?;
        invalidate(&f, &d, &point, 1).await?;
        measures.push(invalidate(&f, &d, &point, 1).await?);
    }
    eprintln!("invalidation shared buffers, 100/10000 unrelated: {measures:?}");
    assert!(
        measures[1] <= measures[0] * 4 + 64,
        "invalidation scanned unrelated ranges: {measures:?}"
    );
    Ok(())
}

#[tokio::test]
async fn disjoint_writes_do_not_rescan_same_span_candidates() -> anyhow::Result<()> {
    let f = postgres("pg-ts-disjoint-cost").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    sqlx::query("SELECT rss_timeseries.create_partition(100,10000)")
        .execute(&f.admin)
        .await?;
    confirmed(
        f.write(&batch("seed", vec![sample(&d, "seed", 1, 1)?])?)
            .await?,
    )?;
    complete(
        &f.store,
        plan(
            "seed",
            MaintenanceAction::Recompute {
                spec: spec(&d, 100_000)?,
                window: window(100_000, 200_000)?,
            },
            1,
        )?,
    )
    .await?;
    let samples = (0..4096)
        .map(|i| sample(&d, &format!("p{i}"), 2 + 2 * i, 1))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let one = batch("one-change", vec![samples[0].clone()])?;
    let many = batch("one-change", samples)?;
    let mut work = Vec::new();
    for (lo, hi) in [(1, 100), (101, 10_000)] {
        sqlx::query("INSERT INTO rss_timeseries.summaries SELECT tenant_id,namespace,spec_digest,semantics,source,generation,series_digest,subject,resource,key,42000+i,42001+i,int8range(42001+i-32768,42001+i,'[)'),42000+i,false,false,data FROM rss_timeseries.summaries CROSS JOIN generate_series($1::bigint,$2::bigint)i WHERE lo=100000").bind(i64::from(lo)).bind(i64::from(hi)).execute(&f.admin).await?;
        sqlx::query("ANALYZE rss_timeseries.summaries")
            .execute(&f.admin)
            .await?;
        invalidate(&f, &d, &one, 0).await?;
        let single = invalidate(&f, &d, &one, 0).await?;
        invalidate(&f, &d, &many, 0).await?;
        work.push((single, invalidate(&f, &d, &many, 0).await?));
    }
    eprintln!("single/4096-disjoint shared buffers at 100/10000 same-span nonmatches: {work:?}");
    assert!(
        work[1].0 <= work[0].0 * 3 + 64 && work[1].1 <= work[0].1 * 2 + 512,
        "repeated scan of disjoint summaries: {work:?}"
    );
    Ok(())
}
