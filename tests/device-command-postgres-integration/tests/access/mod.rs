use super::support::*;
use anyhow::{Result, ensure};
use rss_device_command::*;
use rss_device_command_postgres::{CommandClock, PgStore};
use rss_transactional_messaging::error::MessagingErrorKind;
#[tokio::test]
async fn independent_logins_and_tenant_visibility() -> Result<()> {
    run(async |db| {
        let mut provision = db.owner.begin().await?;
        sqlx::raw_sql(
            "CREATE ROLE device_peer LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'fixture-only'",
        )
        .execute(&mut *provision)
        .await?;
        grant(&mut provision, "device_peer").await?;
        provision.commit().await?;
        let peer = Caller::connect(db.pg, "device_peer", DOMAIN, BatchLimit::default()).await?;
        let first = scope(TENANT, DEVICE)?;
        let second = scope(OTHER, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(first, coord).await?;
        db.caller.queue("first", first, coord, direct()).await?;
        peer.initialize(second, coord).await?;
        peer.queue("peer", second, coord, direct()).await?;
        for (s, want) in [(first, "first"), (second, "peer")] {
            let rows = peer
                .attempt(s, |_, tx| {
                    Box::pin(async move {
                        tx.with_connection(|c| {
                            Box::pin(async move {
                                sqlx::query_scalar::<_, String>(
                                    "SELECT command_id FROM rss_device_command.commands",
                                )
                                .fetch_all(c)
                                .await
                            })
                        })
                        .await
                    })
                })
                .await?
                .into_result()?;
            assert_eq!(rows, [want]);
        }
        peer.runtime.close().await;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn same_login_cannot_reuse_another_runtime_transaction() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(s, coord).await?;
        let peer = Caller::connect(db.pg, "device_runtime", DOMAIN, BatchLimit::default()).await?;
        let writer = db.caller.writer.clone();
        let ctor = peer
            .attempt(s, move |_, tx| {
                Box::pin(async move {
                    PgStore::new(tx, writer, CommandClock::Postgres, BatchLimit::default())
                        .await
                        .map(drop)
                })
            })
            .await?;
        ensure!(
            ctor.into_result()
                .err()
                .is_some_and(|e| e.error().kind() == MessagingErrorKind::Invariant),
            "foreign constructor accepted"
        );
        let foreign = db.caller.store.clone();
        let intent = spec("foreign", s, coord)?;
        let write = peer
            .attempt(s, move |_, tx| {
                Box::pin(async move { foreign.queue(tx, intent, direct()).await })
            })
            .await?;
        ensure!(
            write
                .into_result()
                .err()
                .is_some_and(|e| e.error().kind() == MessagingErrorKind::Invariant),
            "foreign write accepted"
        );
        assert_eq!(db.caller.load("foreign", s).await?, None);
        peer.runtime.close().await;
        Ok(())
    })
    .await
}
