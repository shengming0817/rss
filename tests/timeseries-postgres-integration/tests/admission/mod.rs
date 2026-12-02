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
    let f =
        Fixture::with_connections("pg-ts-retire", StorageProfile::PostgreSQL, limits()?, 3).await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let register = |version| -> anyhow::Result<_> {
        let mut spec = d.spec().clone();
        spec.version = version;
        Ok(Authorized::<DefinitionMutation>::verify(
            &authority(TENANT)?,
            DefinitionMutation::Register {
                definition: Definition::new(spec)?,
                expected_latest: Some(d.digest()?),
            },
        )?)
    };
    let (v2, v3) = (register(2)?, register(3)?);
    let cutoff = deadline()?;
    let (a, b) = tokio::join!(f.store.change(&v2, cutoff), f.store.change(&v3, cutoff));
    assert!(matches!(
        (a, b),
        (Ok(Outcome::Accepted(_)), Err(Error::Conflict))
            | (Err(Error::Conflict), Ok(Outcome::Accepted(_)))
    ));
    let original = batch("before", vec![sample(&d, "seed", 1, 1)?])?;
    confirmed(f.write(&original).await?)?;
    let mut gate = f.admin.begin().await?;
    sqlx::query("SELECT 1 FROM rss_timeseries.definitions WHERE version=1 FOR UPDATE")
        .execute(&mut *gate)
        .await?;
    let retire = Authorized::<DefinitionMutation>::verify(
        &authority(TENANT)?,
        DefinitionMutation::Retire {
            id: DefinitionId {
                scope: d.spec().scope.clone(),
                key: d.spec().key.clone(),
                version: NonZeroU64::MIN,
            },
            expected: d.digest()?,
        },
    )?;
    let b = batch("after", vec![sample(&d, "new", 2, 2)?])?;
    let writer = async {
        f.pid_waiting("transactionid", "%put_definition%").await?;
        anyhow::Ok(f.write(&b).await)
    };
    let unlock = async {
        // A second waiter can queue on the tuple before reaching the xid lock.
        testkit::await_try(Duration::from_secs(8), async || {
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity w JOIN pg_stat_activity r ON r.pid=ANY(pg_blocking_pids(w.pid)) WHERE w.usename='ts_runtime' AND w.query LIKE '%admit_batch%' AND r.usename='ts_runtime' AND r.query LIKE '%put_definition%')").fetch_one(&f.admin).await?;
            anyhow::Ok(blocked.then_some(()))
        }).await.map_err(|err| anyhow::anyhow!("writer did not queue behind public retirement: {err}"))?;
        gate.commit().await?;
        anyhow::Ok(())
    };
    let (retired, result, ()) = tokio::try_join!(
        async { anyhow::Ok(confirmed(f.store.change(&retire, deadline()?).await?)?) },
        writer,
        unlock
    )?;
    assert_eq!(retired.state, DefinitionState::Retired);
    let Outcome::Replay(repeated) = f.store.change(&retire, deadline()?).await? else {
        anyhow::bail!("the same public retirement did not replay");
    };
    assert_eq!(repeated.state, DefinitionState::Retired);
    assert_eq!(repeated.definition.digest()?, d.digest()?);
    assert_eq!(result.err(), Some(Error::Retired));
    assert!(matches!(f.write(&original).await?, Outcome::Replay(_)));
    assert_eq!(f.count().await?, 1);
    Ok(())
}
