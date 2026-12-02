use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;
use rss_transactional_messaging::error::MessagingErrorKind;
use rss_transactional_messaging_postgres::PgError;
use tokio::sync::oneshot;

async fn coordinate(db: &Db<'_>, s: Scope) -> Result<(i64, i64)> {
    Ok(sqlx::query_as("SELECT generation,authority_epoch FROM rss_device_command.authorities WHERE tenant_id=$1::uuid AND device_id=$2::uuid")
        .bind(s.tenant().to_string()).bind(s.device().as_uuid().to_string()).fetch_one(&db.owner).await?)
}

#[tokio::test]
async fn all_pages_follow_the_authority_transaction() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let peer = scope(TENANT, PEER_DEVICE)?;
        let old = Coordinate::new(1, 1)?;
        let next = Coordinate::new(1, 2)?;
        let c = &db.caller;
        c.initialize(s, old).await?;
        c.initialize(peer, old).await?;
        let delivery = || -> Result<Delivery> {
            Ok(Delivery::Outbox(message(
                "queued-b",
                s,
                DOMAIN,
                b"unchanged",
            )?))
        };
        let a = c.queue("a", s, old, direct()).await?;
        let b = c.queue("b", s, old, delivery()?).await?;
        let terminal = c.queue("closed", s, old, direct()).await?;
        let terminal = c
            .attempt(s, move |st, tx| {
                Box::pin(async move { st.cancel(tx, s, terminal.spec().id(), old).await })
            })
            .await?
            .into_result()?
            .command;
        let other = c.queue("peer", peer, old, direct()).await?;
        let rollback = c
            .attempt(s, move |st, tx| {
                Box::pin(async move {
                    st.advance(tx, s, old, next).await?;
                    Err::<(), PgError>(sqlx::Error::RowNotFound.into())
                })
            })
            .await?;
        ensure!(
            rollback.fold(
                |_| false,
                |_| false,
                |_| true,
                |_| false,
                |_| false,
                |_| false
            ),
            "unconfirmed rollback"
        );
        assert_eq!(coordinate(db, s).await?, (1, 1));
        assert_eq!(c.load("a", s).await?, Some(a.clone()));
        assert_eq!(c.load("b", s).await?, Some(b.clone()));
        for _ in 0..2 {
            c.attempt(s, move |st, tx| {
                Box::pin(async move { st.advance(tx, s, old, next).await })
            })
            .await?
            .into_result()?;
        }
        assert_eq!(coordinate(db, s).await?, (1, 2));
        for original in [a, b] {
            let actual = c
                .load(original.spec().id().as_str(), s)
                .await?
                .context("superseded command missing")?;
            assert_eq!(
                (actual.status(), actual.version()),
                (Status::Superseded, original.version() + 1)
            );
            assert_eq!(actual.record().delivery, original.record().delivery);
        }
        assert_eq!(
            Some(c.queue("b", s, old, delivery()?).await?),
            c.load("b", s).await?
        );
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rss_transactional_messaging.outbox WHERE message_id='queued-b'",
        )
        .fetch_one(&db.owner)
        .await?;
        assert_eq!(count, 1);
        assert_eq!(c.load("peer", peer).await?, Some(other));
        assert_eq!(c.load("closed", s).await?, Some(terminal));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn ordinary_commands_share_authority_and_takeover_fences_waiter() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let old = Coordinate::new(1, 1)?;
        let next = Coordinate::new(2, 2)?;
        db.caller.initialize(s, old).await?;
        for takeover in [false, true] {
            let (ready, started) = oneshot::channel();
            let (release, done) = oneshot::channel();
            let intent = spec("one", s, old)?;
            let holder = db.caller.attempt(s, move |st, tx| {
                Box::pin(async move {
                    if takeover {
                        st.advance(tx, s, old, next).await?;
                    } else {
                        st.queue(tx, intent, direct()).await?;
                    }
                    let pid = tx
                        .with_connection(|c| {
                            Box::pin(async move {
                                sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                                    .fetch_one(c)
                                    .await
                            })
                        })
                        .await?;
                    ready.send(pid).map_err(|_| sqlx::Error::PoolClosed)?;
                    done.await.map_err(|_| sqlx::Error::PoolClosed)?;
                    Ok(())
                })
            });
            let observe = async {
                let pid = started.await?;
                if takeover {
                    let intent = spec("stale", s, old)?;
                    let waiter = db.caller.attempt(s, move |st, tx| {
                        Box::pin(async move { st.queue(tx, intent, direct()).await })
                    });
                    let unlock = async {
                        super::barrier::waiting(&db.owner, pid, None).await?;
                        release
                            .send(())
                            .map_err(|_| anyhow::anyhow!("holder disappeared"))
                    };
                    let (result, ()) = tokio::try_join!(waiter, unlock)?;
                    ensure!(
                        result
                            .into_result()
                            .err()
                            .is_some_and(|e| e.error().kind() == MessagingErrorKind::OwnershipLost),
                        "stale queue was not fenced"
                    );
                } else {
                    db.caller.queue("two", s, old, direct()).await?;
                    release
                        .send(())
                        .map_err(|_| anyhow::anyhow!("holder disappeared"))?;
                }
                anyhow::Ok(())
            };
            let (result, ()) = tokio::try_join!(holder, observe)?;
            result.into_result()?;
        }
        assert_eq!(db.caller.load("stale", s).await?, None);
        db.caller.queue("current", s, next, direct()).await?;
        Ok(())
    })
    .await
}
