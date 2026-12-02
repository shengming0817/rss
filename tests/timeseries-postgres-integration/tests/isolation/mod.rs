use super::*;

#[tokio::test]
async fn a_reused_backend_enforces_rls_and_readmission_checks_partitions() -> anyhow::Result<()> {
    let f = postgres("pg-ts-rls").await?;
    for (tenant, value) in [(TENANT, 7), (OTHER, 42)] {
        let d = definition(tenant)?;
        f.register(&d).await?;
        confirmed(
            f.write(&batch("same", vec![sample(&d, "same", 1, value)?])?)
                .await?,
        )?;
    }
    for (tenant, value) in [(OTHER, 42), (TENANT, 7)] {
        let d = definition(tenant)?;
        let q =
            Authorized::<Query>::verify(&authority(tenant)?, query(&d, QueryMode::History, 4)?)?;
        assert_eq!(f.parent_tenants(tenant).await?, [tenant]);
        let page = f.store.query(&q, None, deadline()?).await?;
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].sample, sample(&d, "same", 1, value)?);
    }
    let bare: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.samples")
        .fetch_one(&f.pool)
        .await?;
    assert_eq!(bare, 0);
    sqlx::query("GRANT UPDATE ON rss_timeseries.samples_0_100 TO ts_runtime")
        .execute(&f.admin)
        .await?;
    assert!(f.reopen().await.is_err());
    sqlx::query("REVOKE UPDATE ON rss_timeseries.samples_0_100 FROM ts_runtime")
        .execute(&f.admin)
        .await?;
    f.reopen().await?;
    sqlx::query("CREATE TABLE public.extra_summary () INHERITS (rss_timeseries.summaries)")
        .execute(&f.admin)
        .await?;
    assert!(matches!(f.reopen().await, Err(Error::Invariant)));
    Ok(())
}
