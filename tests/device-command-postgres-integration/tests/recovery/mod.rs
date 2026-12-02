use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;
use rss_transactional_messaging::error::MessagingErrorKind;
use rss_transactional_messaging_postgres::PgError;
use tokio::sync::oneshot;

#[tokio::test]
async fn exact_slots_use_persisted_domain_and_preserve_request_order() -> Result<()> {
    run(async |db| {
        let c = &db.caller;
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        c.initialize(s, coord).await?;
        let other = Caller::connect(
            db.pg,
            "device_runtime",
            "other-domain",
            BatchLimit::default(),
        )
        .await?;
        other
            .queue(
                "confirmed",
                s,
                coord,
                Delivery::Outbox(message("dispatch-other", s, "other-domain", b"a")?),
            )
            .await?;
        publish(&other, s, "other-domain", 1).await?;
        let pending = c
            .queue(
                "pending",
                s,
                coord,
                Delivery::Outbox(message("dispatch-here", s, DOMAIN, b"b")?),
            )
            .await?;
        let closed = c.queue("closed", s, coord, direct()).await?;
        let closed = c
            .attempt(s, move |st, tx| {
                Box::pin(async move { st.cancel(tx, s, closed.spec().id(), coord).await })
            })
            .await?
            .into_result()?
            .command;
        let slots = c
            .exact(s, &["pending", "missing", "confirmed", "closed"])
            .await?;
        let confirmed = c
            .load("confirmed", s)
            .await?
            .context("published command missing")?;
        assert_eq!(confirmed.status(), Status::Published);
        assert_eq!(slots, [Some(pending), None, Some(confirmed), Some(closed)]);
        let outside = scope(TENANT, PEER_DEVICE)?;
        c.initialize(outside, coord).await?;
        c.queue("outside", outside, coord, direct()).await?;
        let ids = [CommandId::parse("missing")?, CommandId::parse("outside")?];
        let bad = c
            .attempt(s, move |st, tx| {
                Box::pin(async move {
                    let page = ExactCommandIds::new(&ids).map_err(|_| sqlx::Error::RowNotFound)?;
                    st.recover_exact(tx, s, page).await
                })
            })
            .await?;
        let failure = failed_as(bad, "rolled-back", "foreign ID reported as missing")?;
        ensure!(
            failure.error().kind() == MessagingErrorKind::OwnershipLost,
            "{failure}"
        );
        other.runtime.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn late_member_cas_conflict_rolls_back_page_and_caller_write() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        let c = &db.caller;
        c.initialize(s, coord).await?;
        let a = c
            .queue(
                "a",
                s,
                coord,
                Delivery::Outbox(message("a", s, DOMAIN, b"a")?),
            )
            .await?;
        let b = c
            .queue(
                "b",
                s,
                coord,
                Delivery::Outbox(message("b", s, DOMAIN, b"b")?),
            )
            .await?;
        publish(c, s, DOMAIN, 2).await?;
        let (ready, started) = oneshot::channel();
        let (release, done) = oneshot::channel();
        let competing = c.attempt(s, move |st, tx| {
            Box::pin(async move {
                let winner = st.cancel(tx, s, b.spec().id(), coord).await?;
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
                Ok(winner.command)
            })
        });
        let recovery = async {
            let pid = started.await?;
            let ids = [CommandId::parse("a")?, CommandId::parse("b")?];
            let marker = spec("0-caller", s, coord)?;
            let attempt = c.attempt(s, move |st, tx| {
                Box::pin(async move {
                    st.queue(tx, marker, direct()).await?;
                    let page = ExactCommandIds::new(&ids).map_err(|_| sqlx::Error::RowNotFound)?;
                    st.recover_exact(tx, s, page).await?;
                    Ok::<_, PgError>(())
                })
            });
            let unlock = async {
                super::barrier::waiting(&db.owner, pid, None).await?;
                release
                    .send(())
                    .map_err(|_| anyhow::anyhow!("competing writer disappeared"))
            };
            let (outcome, ()) = tokio::try_join!(attempt, unlock)?;
            let failure = failed_as(outcome, "rolled-back", "page CAS conflict")?;
            ensure!(
                failure.error().kind() == MessagingErrorKind::Transient,
                "{failure}"
            );
            anyhow::Ok(())
        };
        let (winner, ()) = tokio::try_join!(competing, recovery)?;
        let winner = winner.into_result()?;
        assert_eq!(winner.status(), Status::Cancelled);
        assert_eq!(c.load("a", s).await?, Some(a));
        assert_eq!(c.load("b", s).await?, Some(winner));
        assert_eq!(c.load("0-caller", s).await?, None);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn uncertain_recovery_page_replays_original_snapshots() -> Result<()> {
    use rss_transactional_messaging_postgres::PgTransactionFault;
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(s, coord).await?;
        for id in ["first", "last"] {
            db.caller
                .queue(
                    id,
                    s,
                    coord,
                    Delivery::Outbox(message(id, s, DOMAIN, b"dispatch")?),
                )
                .await?;
        }
        publish(&db.caller, s, DOMAIN, 2).await?;
        let ids = [CommandId::parse("last")?, CommandId::parse("first")?];
        db.caller
            .runtime
            .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
        let outcome = db
            .caller
            .attempt(s, move |st, tx| {
                Box::pin(async move {
                    let page = ExactCommandIds::new(&ids).map_err(|_| sqlx::Error::RowNotFound)?;
                    st.recover_exact(tx, s, page).await
                })
            })
            .await?;
        failed_as(outcome, "commit-unknown", "ambiguous page commit")?;
        let fresh = Caller::connect(db.pg, "device_runtime", DOMAIN, BatchLimit::default()).await?;
        let mut before = Vec::new();
        for id in ["last", "first"] {
            let row = fresh
                .load(id, s)
                .await?
                .context("durable page member missing")?;
            ensure!(
                row.status() == Status::Published
                    && row.version() == 2
                    && row.record().dispatched_at.is_some(),
                "incomplete committed page"
            );
            before.push(Some(row));
        }
        assert_eq!(fresh.exact(s, &["last", "first"]).await?, before);
        for (id, row) in ["last", "first"].into_iter().zip(before) {
            assert_eq!(fresh.load(id, s).await?, row);
        }
        fresh.runtime.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn publication_observed_after_deadline_expires_the_command() -> Result<()> {
    run(async |db|{
        let s=scope(TENANT,DEVICE)?;
        let current=Coordinate::new(1,1)?;
        let caller=&db.caller;
        caller.initialize(s,current).await?;
        let end:i64=sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint+4000000")
            .fetch_one(&db.owner).await?;
        let id=CommandId::parse("expiring")?;
        let intent=CommandSpec::new(s,id,current,StateDigest::from_bytes([7;32]),end);
        let delivery=Delivery::Outbox(message("expiring",s,DOMAIN,b"dispatch")?);
        caller.attempt(s,move |st,tx|Box::pin(async move{st.queue(tx,intent,delivery).await})).await?.into_result()?;
        publish(caller,s,DOMAIN,1).await?;
        let mut gate=db.owner.begin().await?;
        sqlx::raw_sql("LOCK TABLE rss_transactional_messaging.outbox IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *gate).await?;
        let pid=super::barrier::pid(&mut gate).await?;
        let release=async {
            let waiter=super::barrier::waiting(&db.owner,pid,None).await?;
            let query:String=sqlx::query_scalar("SELECT query FROM pg_stat_activity WHERE pid=$1")
                .bind(waiter).fetch_one(&db.owner).await?;
            ensure!(query.contains("rss_transactional_messaging.outbox") && query.trim_start().starts_with("SELECT"),
                "expected publication lookup to be waiting, got {query}");
            sqlx::query("SELECT pg_sleep(greatest(0,$1::bigint/1000000.0-extract(epoch FROM clock_timestamp()))::double precision)")
                .bind(end).execute(&mut *gate).await?;
            gate.commit().await?;
            anyhow::Ok(())
        };
        let (page,())=tokio::try_join!(caller.exact(s,&["expiring"]),release)?;
        let persisted=caller.load("expiring",s).await?.context("missing expired command")?;
        assert_eq!(page,[Some(persisted.clone())]);
        assert_eq!(persisted.status(),Status::TimedOut);
        assert_eq!(persisted.record().dispatched_at,None);
        ensure!(persisted.record().terminal_at.is_some_and(|t|t>=end),"premature timeout");
        Ok(())
    }).await
}
