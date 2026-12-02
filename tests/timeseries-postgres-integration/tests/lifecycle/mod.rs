use super::*;

async fn step(f: &Fixture, r: MaintenanceRequest) -> anyhow::Result<MaintenanceProgress> {
    confirmed(
        f.store
            .step(
                &Authorized::<MaintenanceRequest>::verify(&authority(TENANT)?, r)?,
                None,
                deadline()?,
            )
            .await?,
    )
}
#[tokio::test]
async fn overlapping_deletions_and_restore_window_protect_raw_cleanup() -> anyhow::Result<()> {
    let f = postgres("pg-ts-restore").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    confirmed(
        f.write(&batch(
            "seed",
            vec![sample(&d, "a", 1, 1)?, sample(&d, "b", 11, 2)?],
        )?)
        .await?,
    )?;
    let selection = spec(&d, 10)?.selection();
    let q = Authorized::<Query>::verify(&authority(TENANT)?, query(&d, QueryMode::History, 4)?)?;
    let wider = q.request().selection().clone();
    for (name, sel, range) in [
        ("exact", selection.clone(), window(0, 20)?),
        ("resource", wider.clone(), window(10, 20)?),
    ] {
        complete(
            &f.store,
            plan(
                name,
                MaintenanceAction::Delete {
                    selection: sel,
                    window: range,
                    restore_until: Timestamp::new(i64::MAX)?,
                },
                1,
            )?,
        )
        .await?;
    }
    complete(
        &f.store,
        plan(
            "restore",
            MaintenanceAction::Restore {
                selection: selection.clone(),
                window: window(0, 20)?,
                deletion_fence: id("exact")?,
            },
            1,
        )?,
    )
    .await?;
    let visible = f.store.query(&q, None, deadline()?).await?;
    assert_eq!(visible.rows.len(), 1);
    assert_eq!(visible.rows[0].sample.input().id, id("a")?);
    assert_eq!(
        f.write(&batch("new", vec![sample(&d, "new", 2, 1)?])?)
            .await
            .err(),
        Some(Error::HistoryExpired)
    );
    complete(
        &f.store,
        plan(
            "cut",
            MaintenanceAction::AdvanceCutoff {
                selection: wider.clone(),
                before: Timestamp::new(20)?,
            },
            1,
        )?,
    )
    .await?;
    let prune = plan(
        "prune",
        MaintenanceAction::Prune {
            selection: wider,
            raw_before: Timestamp::new(20)?,
            summaries_before: Timestamp::new(0)?,
        },
        1,
    )?;
    assert!(matches!(
        step(&f, prune.clone()).await?,
        MaintenanceProgress::Blocked {
            reason: MaintenanceBlock::RestoreWindow
        }
    ));
    assert_eq!(f.count().await?, 2);
    sqlx::query("UPDATE rss_timeseries.fences SET restore_until=0 WHERE id='resource'")
        .execute(&f.admin)
        .await?;
    complete(&f.store, prune).await?;
    assert_eq!(f.count().await?, 0);
    Ok(())
}

#[tokio::test]
async fn dirty_rollups_and_replay_guarantees_block_physical_reclamation() -> anyhow::Result<()> {
    let f = postgres("pg-ts-reclaim").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let b = batch(
        "original",
        vec![sample(&d, "a", 1, 5)?, sample(&d, "b", 2, 2)?],
    )?;
    confirmed(f.write(&b).await?)?;
    let sp = spec(&d, 10)?;
    let recalc = |name| {
        plan(
            name,
            MaintenanceAction::Recompute {
                spec: sp.clone(),
                window: window(0, 10)?,
            },
            1,
        )
    };
    complete(&f.store, recalc("first")?).await?;
    confirmed(
        f.write(&batch("late", vec![sample(&d, "late", 0, 10)?])?)
            .await?,
    )?;
    let selection = sp.selection();
    complete(
        &f.store,
        plan(
            "cut",
            MaintenanceAction::AdvanceCutoff {
                selection: selection.clone(),
                before: Timestamp::new(10)?,
            },
            1,
        )?,
    )
    .await?;
    let prune = |name, summary| {
        plan(
            name,
            MaintenanceAction::Prune {
                selection: selection.clone(),
                raw_before: Timestamp::new(10)?,
                summaries_before: Timestamp::new(summary)?,
            },
            1,
        )
    };
    assert!(matches!(
        step(&f, prune("raw", 0)?).await?,
        MaintenanceProgress::Blocked {
            reason: MaintenanceBlock::DirtySummary
        }
    ));
    complete(&f.store, recalc("updated")?).await?;
    complete(&f.store, prune("raw", 0)?).await?;
    assert_eq!(f.count().await?, 0);
    assert!(
        matches!(aggregate(&f.store,sp,0,10).await?.buckets[0].value,AggregateValue::Mean{sum:Sum::U128(17),count} if count.get()==3)
    );
    complete(
        &f.store,
        plan(
            "close",
            MaintenanceAction::CloseStream {
                stream: b.stream().clone(),
            },
            1,
        )?,
    )
    .await?;
    let expiry = plan(
        "expire",
        MaintenanceAction::ExpireReceipts {
            stream: b.stream().clone(),
            before: Timestamp::new(i64::MAX)?,
        },
        1,
    )?;
    assert!(matches!(
        step(&f, expiry.clone()).await?,
        MaintenanceProgress::Blocked {
            reason: MaintenanceBlock::ReplayGuarantee
        }
    ));
    sqlx::query("UPDATE rss_timeseries.batches SET received_at=1,replay_until=2")
        .execute(&f.admin)
        .await?;
    complete(&f.store, expiry).await?;
    let reclaim = plan(
        "reclaim",
        MaintenanceAction::Reclaim {
            stream: b.stream().clone(),
        },
        1,
    )?;
    assert!(matches!(
        step(&f, reclaim.clone()).await?,
        MaintenanceProgress::Blocked {
            reason: MaintenanceBlock::RetainedData
        }
    ));
    complete(&f.store, prune("summaries", 10)?).await?;
    complete(&f.store, reclaim).await?;
    let identities: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.sample_identities")
            .fetch_one(&f.admin)
            .await?;
    assert_eq!(identities, 0);
    assert_eq!(
        f.write(&batch("future", vec![sample(&d, "future", 22, 9)?])?)
            .await
            .err(),
        Some(Error::HistoryExpired)
    );
    Ok(())
}
