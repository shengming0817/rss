use super::*;
use anyhow::Context as _;
use rss_projection::{ErrorKind as ProjectionError, Source};

#[tokio::test]
async fn released_position_invalidates_cursor_but_kept_reference_remains_resolvable()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], async |db| {
        let store = Arc::new(store(db).await?);
        let live = scope(pg::TENANT, "live", "one")?;
        let old = scope(pg::TENANT, "old", "one")?;
        for s in [&live, &old] {
            activate(&store, s, None).await?;
        }
        store
            .receive(
                &report(&old, "partial", 0, Body::Partial(vec![]))?,
                deadline(),
            )
            .await?;
        for (s, id, seq) in [
            (&live, "first", 1),
            (&old, "second", 1),
            (&live, "third", 2),
        ] {
            store.receive(&snapshot(s, id, seq)?, deadline()).await?;
        }
        let source = source(store.clone(), pg::TENANT, Batch::MAX_ENCODED_BYTES)?;
        let time = Budget::default();
        let c = time.control();
        let all = events(source.read(source.scope(), None, page(3)?, &c).await?)?;
        assert_eq!(all.len(), 3);
        retire(&store, &old, 1).await?;
        let maint = maintenance(db).await?;
        let cutoff = eligible(db).await?;
        let first = maint
            .reclaim(
                grant(&old, cutoff, 0)?,
                ScanWindow::new(None, 1)?,
                deadline(),
            )
            .await?;
        assert_eq!((first.reclaimed, first.last_examined), (1, Some(0)));
        assert_eq!(source.bounds(&c).await?.expired_through, None);
        let released = maint
            .reclaim(
                grant(&old, cutoff, 2)?,
                ScanWindow::new(first.last_examined, 1)?,
                deadline(),
            )
            .await?;
        assert_eq!(released.reclaimed, 1);
        let floor = all[1].position();
        let bounds = source.bounds(&c).await?;
        assert_eq!(
            (bounds.expired_through, bounds.high_water),
            (Some(floor), Some(all[2].position()))
        );
        let err = source
            .read(source.scope(), Some(all[0].position()), page(3)?, &c)
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("stale cursor accepted"))?;
        assert_eq!(err.kind(), ProjectionError::HistoryExpired);
        assert_eq!(err.diagnostic().and_then(|d| d.position()), Some(floor));
        assert_eq!(
            events(
                source
                    .read(source.scope(), Some(floor), page(3)?, &c)
                    .await?
            )?,
            all[2..]
        );
        assert_eq!(
            source
                .resolve(&all[0], &c)
                .await?
                .record()
                .batch()
                .id()
                .as_str(),
            "first"
        );
        assert_eq!(
            source
                .resolve(&all[1], &c)
                .await
                .err()
                .context("operation unexpectedly succeeded")?
                .kind(),
            ProjectionError::HistoryExpired
        );
        let id = Id::new("second")?;
        let LookupOutcome::Expired(fingerprint) =
            store.lookup(&read(&old)?, &id, deadline()).await?
        else {
            anyhow::bail!("missing expired header")
        };
        assert_eq!(
            rss_observation_postgres::reference_event(
                source.scope(),
                floor,
                &old,
                &id,
                fingerprint
            )?,
            all[1]
        );
        maint.close(deadline()).await?;
        Ok(())
    })
    .await
}
