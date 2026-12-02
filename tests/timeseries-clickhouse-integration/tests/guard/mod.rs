use super::*;
#[tokio::test]
async fn revoke_drains_a_real_query_with_an_old_guard_snapshot() -> anyhow::Result<()> {
    prove("ch-drain", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let replacement = f.reopen().await?;
        // Fixture-only deterministic pause inside the real PostgreSQLSource statement.
        // Its MVCC snapshot predates revocation, so guard rereading alone cannot save it.
        sqlx::raw_sql("CREATE FUNCTION rss_ts_ch.test_guard_wait() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
                BEGIN PERFORM pg_advisory_xact_lock(2813); RETURN true; END $$;
            ALTER VIEW rss_ts_ch.active_attempts RENAME TO installed_active_attempts;
            CREATE VIEW rss_ts_ch.active_attempts WITH (security_barrier=true) AS
              SELECT a.* FROM rss_ts_ch.installed_active_attempts a WHERE rss_ts_ch.test_guard_wait();
            ALTER VIEW rss_ts_ch.active_attempts OWNER TO ch_owner;
            GRANT SELECT ON rss_ts_ch.active_attempts TO ch_guard").execute(&f.admin).await?;
        let mut blocker = f.admin.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock(2813)")
            .execute(&mut *blocker)
            .await?;
        let b = batch("blocked", vec![sample(&d, "blocked", 10, 3)?])?;
        let writer = Box::pin(f.write(&b));
        let recover = async {
            tokio::time::timeout(Duration::from_secs(10),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND objid=2813 AND NOT granted)").fetch_one(&f.admin).await?;
                if waiting {break;}tokio::time::sleep(Duration::from_millis(20)).await;
            }Ok::<_,anyhow::Error>(())
        }).await??;
            let (attempt, query_id, revision):(String,String,i64)=sqlx::query_as("SELECT id::text,query_id::text,revision FROM rss_ts_ch.attempts WHERE allowed AND target='raw'").fetch_one(&f.admin).await?;
            let active=format!("SELECT count() FROM system.processes WHERE query_id='{query_id}'");
            assert_eq!(f.ch.sql(&active).await?.trim(),"1");
            let auth = authority(TENANT)?;
            let recovery = Box::pin(replacement.recover(
                &d.spec().scope,
                &auth,
                Deadline::from_timeout(&Timer, Duration::from_secs(30))?,
            ));
            let release = async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        if f.ch
                            .sql(&format!("SELECT count() FROM system.processes WHERE startsWith(query,'KILL QUERY') AND position(query,'{query_id}')>0"))
                            .await?
                            .trim()
                            != "0"
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
                let (old,allowed):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER (WHERE id=$1::text::uuid AND NOT allowed),count(*) FILTER (WHERE allowed) FROM rss_ts_ch.attempts WHERE target='raw' AND revision=$2")
                    .bind(&attempt).bind(revision).fetch_one(&f.admin).await?;
                assert_eq!((old,allowed),(1,0),"old query must finish before replacement admission");
                sqlx::query("SELECT pg_advisory_unlock(2813)")
                    .execute(&mut *blocker)
                    .await?;
                Ok::<_, anyhow::Error>(())
            };
            let (recovered, released) = tokio::join!(recovery, release);
            released?;
            anyhow::ensure!(
                confirmed(recovered?)?.is_some(),
                "production recovery after drain"
            );
            Ok::<_, anyhow::Error>(())
        };
        let (written, recovered) = tokio::join!(writer, recover);
        recovered?;
        assert!(matches!(written?, Outcome::Unknown));
        assert_eq!(f.read(&d).await?.rows.len(), 1);
        assert_eq!(
            f.ch.sql(
                "SELECT count() FROM system.processes WHERE query LIKE 'INSERT INTO rss_ts_ch.raw%'"
            )
            .await?
            .trim(),
            "0"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn delayed_summary_insert_cannot_recreate_the_removed_object() -> anyhow::Result<()> {
    prove("ch-late-summary", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let b = stream_batch(&d, "source", "seed", 5)?;
        f.maintain(
            "close",
            MaintenanceAction::CloseStream {
                stream: b.stream().clone(),
            },
        )
        .await?;
        let q = count_query(&b, 100, 1)?;
        let spec = q.request().spec().clone();
        let relay = Relay::new(f.ch).await?;
        let writer = relay.store(f.pool(2).await?, limits()?).await?;
        let request = Authorized::<MaintenanceRequest>::verify(
            &authority(TENANT)?,
            MaintenanceRequest::new(
                id("build")?,
                MaintenanceAction::Recompute {
                    spec: spec.clone(),
                    window: window(0, 100)?,
                },
                MaintenanceBudget {
                    rows: NonZeroU32::new(4).ok_or(Error::Invariant)?,
                    buckets: NonZeroU32::MIN,
                },
            )?,
        )?;
        let mut next = None;
        let mut gate = relay.gate(Point::SummaryInsert, Stage::Before).await;
        for _ in 0..6 {
            match writer.step(&request, next.as_ref(), deadline()?).await? {
                Outcome::Accepted(MaintenanceProgress::More { next: cursor, .. }) => {
                    next = Some(cursor)
                }
                Outcome::Unknown => break,
                other => anyhow::bail!("unexpected summary preparation: {other:?}"),
            }
        }
        gate.wait().await?;
        let attempt: String = sqlx::query_scalar(
            "SELECT id::text FROM rss_ts_ch.attempts WHERE allowed AND target='summaries'",
        )
        .fetch_one(&f.admin)
        .await?;
        let other = Stream::new(b.stream().scope().clone(), id("other")?, id("generation")?);
        f.maintain(
            "close-other",
            MaintenanceAction::CloseStream {
                stream: other.clone(),
            },
        )
        .await?;
        assert!(matches!(
            f.maintain(
                "reclaim-other",
                MaintenanceAction::Reclaim { stream: other }
            )
            .await?,
            MaintenanceProgress::Complete { .. }
        ));
        assert!(matches!(
            f.maintain(
                "early",
                MaintenanceAction::Reclaim {
                    stream: b.stream().clone()
                }
            )
            .await?,
            MaintenanceProgress::Blocked {
                reason: MaintenanceBlock::PendingWrite
            }
        ));
        assert!(matches!(
            f.maintain(
                "prune",
                MaintenanceAction::Prune {
                    selection: spec.selection(),
                    raw_before: Timestamp::new(0)?,
                    summaries_before: Timestamp::new(100)?
                }
            )
            .await?,
            MaintenanceProgress::Complete { .. }
        ));
        let permits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rss_ts_ch.attempts WHERE id=$1::text::uuid AND allowed",
        )
        .bind(&attempt)
        .fetch_one(&f.admin)
        .await?;
        assert_eq!(permits, 0);
        gate.deliver().await?;
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.summaries")
                .await?
                .trim(),
            "0"
        );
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
        assert!(matches!(
            writer.step(&request, next.as_ref(), deadline()?).await,
            Err(Error::HistoryExpired)
        ));
        Ok(())
    })
    .await
}
