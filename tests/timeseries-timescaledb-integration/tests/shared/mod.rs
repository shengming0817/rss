use super::*;
#[tokio::test]
async fn new_chunks_remain_private_and_parent_reads_follow_the_tenant() -> anyhow::Result<()> {
    let f = deployment("ts-shared-acl", false).await?;
    for (t, v) in [(TENANT, 1), (OTHER, 15)] {
        let d = definition(t)?;
        f.register(&d).await?;
        let b = batch(
            "same",
            vec![sample(&d, "early", 1, v)?, sample(&d, "later", 101, v)?],
        )?;
        if t == TENANT {
            check_single_slot(&f, &d, &b).await?;
        } else {
            confirmed(f.write(&b).await?)?;
        }
    }
    for (t, v) in [(OTHER, 15), (TENANT, 1)] {
        let d = definition(t)?;
        let q = Authorized::<Query>::verify(&authority(t)?, query(&d, QueryMode::History, 4)?)?;
        assert_eq!(f.parent_tenants(t).await?, [t, t]);
        let page = f.store.query(&q, None, deadline()?).await?;
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows[1].sample, sample(&d, "later", 101, v)?);
    }
    let chunks:Vec<String>=sqlx::query_scalar("SELECT format('SELECT count(*) FROM %I.%I',chunk_schema,chunk_name) FROM timescaledb_information.chunks WHERE hypertable_schema='rss_timeseries'").fetch_all(&f.admin).await?;
    assert_eq!(chunks.len(), 2);
    for query in chunks {
        let denied = sqlx::raw_sql(sqlx::AssertSqlSafe(query.as_str()))
            .execute(&f.pool)
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("runtime read a physical chunk"))?;
        assert_eq!(
            denied.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501")
        );
    }
    sqlx::query("GRANT USAGE ON SCHEMA rss_timeseries_chunks TO ts_runtime")
        .execute(&f.admin)
        .await?;
    assert!(f.reopen().await.is_err());
    sqlx::query("REVOKE USAGE ON SCHEMA rss_timeseries_chunks FROM ts_runtime")
        .execute(&f.admin)
        .await?;
    f.reopen().await?;
    sqlx::query("CREATE TABLE public.extra_summary () INHERITS (rss_timeseries.summaries)")
        .execute(&f.admin)
        .await?;
    assert!(matches!(f.reopen().await, Err(Error::Invariant)));
    Ok(())
}
