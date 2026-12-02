use super::*;

async fn prepare(
    f: &Fixture,
    d: &Definition,
) -> anyhow::Result<(SummarySpec, Authorized<MaintenanceRequest>)> {
    f.register(d).await?;
    confirmed(
        f.write(&batch("seed", vec![sample(d, "a", 1, 11)?])?)
            .await?,
    )?;
    let sp = spec(d, 10)?;
    let req = Authorized::<MaintenanceRequest>::verify(
        &authority(TENANT)?,
        plan(
            "publish",
            MaintenanceAction::Recompute {
                spec: sp.clone(),
                window: window(0, 10)?,
            },
            2,
        )?,
    )?;
    let more = confirmed(f.store.step(&req, None, deadline()?).await?)?;
    anyhow::ensure!(
        matches!(more, MaintenanceProgress::More { .. }),
        "expected pending native refresh"
    );
    Ok((sp, req))
}

#[tokio::test]
async fn a_committed_refresh_survives_loss_of_its_publication_transaction() -> anyhow::Result<()> {
    let f = deployment("ts-native-publication", true).await?;
    let (sp, req) = prepare(&f, &definition(TENANT)?).await?;
    let mut gate = f.admin.begin().await?;
    sqlx::query("LOCK TABLE rss_timeseries.summaries IN SHARE MODE")
        .execute(&mut *gate)
        .await?;
    let interrupt = async {
        let pid = f
            .pid_waiting("relation", "SELECT rss_timeseries.put_summary%")
            .await?;
        let materialized: String =
            sqlx::query_scalar("SELECT total::text FROM rss_timeseries.gauge_10")
                .fetch_one(&f.admin)
                .await?;
        assert_eq!(materialized, "11");
        let canonical: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.summaries")
            .fetch_one(&f.admin)
            .await?;
        assert_eq!(canonical, 0);
        let stopped: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
            .bind(pid)
            .fetch_one(&f.admin)
            .await?;
        assert!(stopped);
        gate.commit().await?;
        anyhow::Ok(())
    };
    let (out, ()) = tokio::try_join!(
        async { anyhow::Ok(f.store.step(&req, None, deadline()?).await) },
        interrupt
    )?;
    assert!(matches!(out, Ok(Outcome::Unknown)));
    let fresh = f.reopen().await?;
    complete_after(&fresh, &req, None).await?;
    let keep = |p: &AggregatePage| matches!(p.buckets[0].value,AggregateValue::Mean{sum:Sum::U128(11),count} if count.get()==1);
    assert!(keep(&aggregate(&fresh, sp.clone(), 0, 10).await?));
    let sel = sp.selection();
    complete(
        &fresh,
        plan(
            "cut",
            MaintenanceAction::AdvanceCutoff {
                selection: sel.clone(),
                before: Timestamp::new(10)?,
            },
            1,
        )?,
    )
    .await?;
    complete(
        &fresh,
        plan(
            "prune",
            MaintenanceAction::Prune {
                selection: sel,
                raw_before: Timestamp::new(10)?,
                summaries_before: Timestamp::new(0)?,
            },
            1,
        )?,
    )
    .await?;
    let physical: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.gauge_10")
        .fetch_one(&f.admin)
        .await?;
    assert_eq!((physical, f.count().await?), (0, 0));
    assert!(keep(&aggregate(&fresh, sp.clone(), 0, 10).await?));
    let pruned = plan(
        "after-prune",
        MaintenanceAction::Recompute {
            spec: sp,
            window: window(0, 10)?,
        },
        2,
    )?;
    assert_eq!(
        fresh
            .step(
                &Authorized::<MaintenanceRequest>::verify(&authority(TENANT)?, pruned)?,
                None,
                deadline()?
            )
            .await
            .err(),
        Some(Error::HistoryExpired)
    );
    Ok(())
}

#[tokio::test]
async fn delete_while_refresh_is_in_flight_fences_its_old_revision() -> anyhow::Result<()> {
    let f = deployment("ts-native-fence", true).await?;
    let (sp, req) = prepare(&f, &definition(TENANT)?).await?;
    let mut gate = f.admin.begin().await?;
    let lock:String=sqlx::query_scalar("SELECT format('LOCK TABLE %I.%I IN ACCESS EXCLUSIVE MODE',materialization_hypertable_schema,materialization_hypertable_name) FROM timescaledb_information.continuous_aggregates WHERE view_schema='rss_timeseries' AND view_name='gauge_10'").fetch_one(&mut *gate).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(lock.as_str()))
        .execute(&mut *gate)
        .await?;
    let delete = async {
        f.pid_waiting("relation", "CALL public.refresh_continuous_aggregate%")
            .await?;
        complete(
            &f.store,
            plan(
                "delete",
                MaintenanceAction::Delete {
                    selection: sp.selection(),
                    window: window(0, 10)?,
                    restore_until: Timestamp::new(i64::MAX)?,
                },
                1,
            )?,
        )
        .await?;
        gate.commit().await?;
        anyhow::Ok(())
    };
    let (out, ()) = tokio::try_join!(
        async { anyhow::Ok(confirmed(f.store.step(&req, None, deadline()?).await?)?) },
        delete
    )?;
    assert!(matches!(out, MaintenanceProgress::More { .. }));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.summaries")
        .fetch_one(&f.admin)
        .await?;
    assert_eq!(count, 0);
    complete_after(&f.store, &req, None).await?;
    assert!(matches!(
        aggregate(&f.store, sp.clone(), 0, 10).await?.buckets[0].value,
        AggregateValue::Missing
    ));
    let physical = || {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT sum(total)::text FROM rss_timeseries.gauge_10",
        )
        .fetch_one(&f.admin)
    };
    assert_eq!(physical().await?, None);
    complete(
        &f.store,
        plan(
            "restore",
            MaintenanceAction::Restore {
                selection: sp.selection(),
                window: window(0, 10)?,
                deletion_fence: id("delete")?,
            },
            1,
        )?,
    )
    .await?;
    complete(
        &f.store,
        plan(
            "restored-refresh",
            MaintenanceAction::Recompute {
                spec: sp.clone(),
                window: window(0, 10)?,
            },
            2,
        )?,
    )
    .await?;
    assert_eq!(physical().await?.as_deref(), Some("11"));
    let page = aggregate(&f.store, sp, 0, 10).await?;
    assert_eq!(page.refreshed_through, Some(Timestamp::new(10)?));
    assert!(
        matches!(page.buckets[0].value, AggregateValue::Mean { sum: Sum::U128(11), count } if count.get()==1)
    );
    Ok(())
}
