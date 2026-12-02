use super::*;
#[tokio::test]
async fn restore_window_and_retained_summary_bound_physical_removal() -> anyhow::Result<()> {
    prove("ch-retention", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let b = batch("seed", vec![sample(&d, "a", 10, 3)?])?;
        confirmed(f.write(&b).await?)?;
        let receipt = authorized_receipt(&b)?;
        let before = Timestamp::new(i64::MAX)?;
        let expire = || MaintenanceAction::ExpireReceipts {
            stream: b.stream().clone(),
            before,
        };
        assert!(matches!(
            f.maintain("early", expire()).await?,
            MaintenanceProgress::Blocked {
                reason: MaintenanceBlock::ReplayGuarantee
            }
        ));
        let Outcome::Replay(replay) = f.write(&b).await? else {
            anyhow::bail!("live receipt lost")
        };
        assert_eq!(replay.identity().digest, b.digest()?);
        let q = count_query(&b, 100, 1)?;
        let selection = q.request().spec().selection();
        let w = window(0, 100)?;
        let end = w.end();
        f.maintain(
            "cut",
            MaintenanceAction::AdvanceCutoff {
                selection: selection.clone(),
                before: end,
            },
        )
        .await?;
        f.maintain(
            "delete",
            MaintenanceAction::Delete {
                selection: selection.clone(),
                window: w,
                restore_until: Timestamp::new(i64::MAX)?,
            },
        )
        .await?;
        assert!(f.read(&d).await?.rows.is_empty());
        let prune = |through| MaintenanceAction::Prune {
            selection: selection.clone(),
            raw_before: end,
            summaries_before: through,
        };
        assert!(matches!(
            f.maintain("blocked", prune(Timestamp::new(0)?)).await?,
            MaintenanceProgress::Blocked {
                reason: MaintenanceBlock::RestoreWindow
            }
        ));
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw").await?.trim(),
            "1"
        );
        f.maintain(
            "restore",
            MaintenanceAction::Restore {
                selection: selection.clone(),
                window: w,
                deletion_fence: id("delete")?,
            },
        )
        .await?;
        assert_eq!(f.read(&d).await?.rows.len(), 1);
        recompute(&f, "keep", &q).await?;
        assert!(matches!(
            f.maintain("raw", prune(Timestamp::new(0)?)).await?,
            MaintenanceProgress::Complete { .. }
        ));
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw").await?.trim(),
            "0"
        );
        let retained = f.store.aggregate(&q, None, deadline()?).await?;
        assert!(
            retained.refreshed_through.is_some()
                && matches!(retained.buckets[0].value, AggregateValue::Count(1))
        );
        assert!(matches!(
            f.maintain("all", prune(end)).await?,
            MaintenanceProgress::Complete { .. }
        ));
        assert!(matches!(
            f.store.aggregate(&q, None, deadline()?).await,
            Err(Error::HistoryExpired)
        ));
        sqlx::query("UPDATE rss_ts_ch.batches SET received_at=1,replay_until=2 WHERE batch_id=$1")
            .bind(b.id().as_str())
            .execute(&f.admin)
            .await?;
        assert!(matches!(
            f.maintain("expire", expire()).await?,
            MaintenanceProgress::Complete { .. }
        ));
        assert!(matches!(
            f.store.receipt(&receipt, deadline()?).await?,
            Lookup::Expired
        ));
        f.maintain(
            "close",
            MaintenanceAction::CloseStream {
                stream: b.stream().clone(),
            },
        )
        .await?;
        assert!(matches!(
            f.maintain(
                "reclaim",
                MaintenanceAction::Reclaim {
                    stream: b.stream().clone()
                }
            )
            .await?,
            MaintenanceProgress::Complete { .. }
        ));
        let reopened = f.reopen().await?;
        assert!(matches!(
            reopened.receipt(&receipt, deadline()?).await?,
            Lookup::Expired
        ));
        assert!(
            write(&reopened, b)
                .await
                .is_err_and(|e| e.downcast_ref::<Error>() == Some(&Error::HistoryExpired))
        );
        Ok(())
    })
    .await
}
