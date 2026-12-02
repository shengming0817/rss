use super::*;
#[tokio::test]
async fn dedicated_store_binds_tenant_owner_and_physical_constraint() -> anyhow::Result<()> {
    let f = deployment("ts-native-identity", true).await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    check_single_slot(&f, &d, &batch("seed", vec![sample(&d, "first", 1, 4)?])?).await?;
    let foreign = definition(OTHER)?;
    assert_eq!(
        f.write(&batch("foreign", vec![sample(&foreign, "first", 1, 9)?])?)
            .await
            .err(),
        Some(Error::Unauthorized)
    );
    assert_eq!(f.count().await?, 1);
    let wrong = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*f.pool.connect_options()).clone())
        .await?;
    let result = PgStore::new(
        f.profile.clone(),
        StoreConnections::Native {
            runtime: f.pool.clone(),
            maintenance: wrong,
        },
        Timer,
        limits()?,
        CursorKey::new([17; 32]),
        deadline()?,
    )
    .await;
    assert!(result.is_err());
    sqlx::query("ALTER TABLE rss_timeseries.samples DROP CONSTRAINT installation_tenant")
        .execute(&f.admin)
        .await?;
    assert!(f.reopen().await.is_err());
    Ok(())
}
