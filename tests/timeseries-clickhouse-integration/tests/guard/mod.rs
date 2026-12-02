use super::*;
#[tokio::test]
async fn revoke_drains_a_real_query_with_an_old_guard_snapshot() -> anyhow::Result<()> {
    prove("ch-drain", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let replacement = f.reopen().await?;
        // Fixture-only deterministic pause inside the real PostgreSQLSource statement.
        // Its MVCC snapshot predates revocation, so guard rereading alone cannot save it.
        sqlx::raw_sql("CREATE FUNCTION rss_ts_ch.test_guard_wait() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN PERFORM pg_advisory_xact_lock(2813); RETURN true; END $$; CREATE OR REPLACE VIEW rss_ts_ch.active_attempts WITH (security_barrier=true) AS SELECT a.tenant_id::text AS tenant,a.namespace,a.id::text AS attempt,a.query_id::text AS query_id,a.target,a.digest,a.revision,i.id::text AS installation FROM rss_ts_ch.attempts a CROSS JOIN rss_ts_ch.installation i WHERE a.allowed AND NOT pg_is_in_recovery() AND (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()) AND rss_ts_ch.test_guard_wait(); ALTER VIEW rss_ts_ch.active_attempts OWNER TO ch_owner;").execute(&f.admin).await?;
        let mut blocker = f.admin.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock(2813)")
            .execute(&mut *blocker)
            .await?;
        let b = batch("blocked", vec![sample(&d, "blocked", 10, 3)?])?;
        let writer = f.write(&b);
        let recover = async {
            tokio::time::timeout(Duration::from_secs(10),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND objid=2813 AND NOT granted)").fetch_one(&f.admin).await?;
                if waiting {break;}tokio::time::sleep(Duration::from_millis(20)).await;
            }Ok::<_,anyhow::Error>(())
        }).await??;
            assert_ne!(
                f.ch.sql(
                    "SELECT count() FROM system.processes WHERE query LIKE 'INSERT INTO rss_ts_ch.raw%'"
                )
                .await?
                .trim(),
                "0"
            );
            let auth = authority(TENANT)?;
            let recovery = replacement.recover(
                &d.spec().scope,
                &auth,
                Deadline::from_timeout(&Timer, Duration::from_secs(30))?,
            );
            let release = async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        if f.ch
                            .sql("SELECT count() FROM system.processes WHERE query LIKE 'KILL QUERY%'")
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
                let revoked: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT FROM rss_ts_ch.attempts WHERE NOT allowed AND target='raw')",
                )
                .fetch_one(&f.admin)
                .await?;
                assert!(revoked, "drain preceded durable revocation");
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
        confirmed(f.write(&b).await?)?;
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
        assert!(
            gate.release().await?,
            "late INSERT did not receive real success"
        );
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.summaries")
                .await?
                .trim(),
            "0"
        );
        Ok(())
    })
    .await
}
