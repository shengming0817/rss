use super::*;
#[tokio::test]
async fn converts_only_whole_chunks_up_to_the_cap_and_preserves_rows() -> anyhow::Result<()> {
    let f = deployment("ts-native-format", true).await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let samples = [1, 101, 201]
        .map(|at| sample(&d, &format!("s{at}"), at, 9))
        .into_iter()
        .collect::<anyhow::Result<Vec<_>>>()?;
    confirmed(f.write(&batch("chunks", samples.clone())?).await?)?;
    for (format, expected, compressed) in [
        (StorageFormat::Columnstore, 1, 1),
        (StorageFormat::Columnstore, 1, 2),
        (StorageFormat::Columnstore, 0, 2),
        (StorageFormat::Rowstore, 1, 1),
    ] {
        assert_eq!(
            confirmed(
                f.store
                    .convert_raw_chunks(window(0, 250)?, NonZeroU32::MIN, format, deadline()?)
                    .await?
            )?,
            expected
        );
        let partial:bool=sqlx::query_scalar("SELECT is_compressed FROM timescaledb_information.chunks WHERE hypertable_schema='rss_timeseries' AND range_start_integer=200").fetch_one(&f.admin).await?;
        assert!(!partial);
        let physical: i64 = sqlx::query_scalar("SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_schema='rss_timeseries' AND is_compressed").fetch_one(&f.admin).await?;
        assert_eq!(physical, compressed);
        let q =
            Authorized::<Query>::verify(&authority(TENANT)?, query(&d, QueryMode::History, 4)?)?;
        assert_eq!(
            f.store
                .query(&q, None, deadline()?)
                .await?
                .rows
                .into_iter()
                .map(|s| s.sample)
                .collect::<Vec<_>>(),
            samples
        );
    }
    Ok(())
}
