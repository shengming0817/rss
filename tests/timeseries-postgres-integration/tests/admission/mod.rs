use super::*;

#[tokio::test]
async fn incomplete_partition_rolls_back_the_batch_and_sample_identities() -> anyhow::Result<()> {
    let f = postgres("pg-ts-atomic").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let a = sample(&d, "a", 1, 1)?;
    let b = batch("both", vec![a.clone(), sample(&d, "b", 101, 2)?])?;
    assert_eq!(f.write(&b).await.err(), Some(Error::Invariant));
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM rss_timeseries.samples),(SELECT count(*) FROM rss_timeseries.sample_identities),(SELECT count(*) FROM rss_timeseries.batches)").fetch_one(&f.admin).await?;
    assert_eq!(counts, (0, 0, 0));
    let mut tx = f.admin.begin().await?;
    sqlx::raw_sql("SET LOCAL ROLE ts_owner; SELECT rss_timeseries.create_partition(100,200)")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    // Distinct runtime pools contend for the same durable identity.
    let other_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*f.pool.connect_options()).clone())
        .await?;
    let other = PgStore::new(
        StorageProfile::PostgreSQL,
        StoreConnections::Runtime(other_pool),
        Timer,
        limits()?,
        CursorKey::new([17; 32]),
        deadline()?,
    )
    .await?;
    let auth = Authorized::<Batch>::verify(&authority(TENANT)?, b.clone())?;
    let (first, second) = tokio::try_join!(f.write(&b), other.write(&auth, deadline()?))?;
    let ((Outcome::Accepted(first), Outcome::Replay(second))
    | (Outcome::Replay(second), Outcome::Accepted(first))) = (first, second)
    else {
        anyhow::bail!("expected exactly one admission and one replay")
    };
    assert_same_receipt(&first, &second);
    assert_eq!((first.new_samples(), first.replayed_samples()), (2, 0));
    let duplicate = batch("again", vec![a])?;
    let replay = confirmed(f.write(&duplicate).await?)?;
    assert_eq!((replay.new_samples(), replay.replayed_samples()), (0, 1));
    let q = Authorized::<Query>::verify(&authority(TENANT)?, query(&d, QueryMode::History, 4)?)?;
    assert!(
        f.store
            .query(&q, None, deadline()?)
            .await?
            .rows
            .iter()
            .all(|r| r.received_at == first.received_at())
    );
    let conflict = batch(
        "conflict",
        vec![sample(&d, "new", 3, 3)?, sample(&d, "a", 1, 9)?],
    )?;
    assert_eq!(f.write(&conflict).await.err(), Some(Error::Conflict));
    assert_eq!(f.count().await?, 2);
    assert!(matches!(
        f.store
            .receipt(
                &Authorized::<ReceiptQuery>::verify(
                    &authority(TENANT)?,
                    receipt_query(&conflict)?
                )?,
                deadline()?
            )
            .await?,
        Lookup::NotVisible
    ));
    Ok(())
}

#[tokio::test]
async fn waiting_writer_observes_committed_retirement() -> anyhow::Result<()> {
    let f = postgres("pg-ts-retire").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let original = batch("before", vec![sample(&d, "seed", 1, 1)?])?;
    confirmed(f.write(&original).await?)?;
    let mut retire = f.admin.begin().await?;
    sqlx::query(
        "UPDATE rss_timeseries.definitions SET retired=true WHERE tenant_id=$1::text::uuid",
    )
    .bind(TENANT)
    .execute(&mut *retire)
    .await?;
    let b = batch("after", vec![sample(&d, "new", 2, 2)?])?;
    let release = async {
        f.pid_waiting("transactionid", "%admit_batch%").await?;
        retire.commit().await?;
        anyhow::Ok(())
    };
    let (result, ()) = tokio::try_join!(async { anyhow::Ok(f.write(&b).await) }, release)?;
    assert_eq!(result.err(), Some(Error::Retired));
    assert!(matches!(f.write(&original).await?, Outcome::Replay(_)));
    assert_eq!(f.count().await?, 1);
    Ok(())
}
