use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;
use rss_transactional_messaging::{error::MessagingErrorKind, transaction::LocalTxAttempt};
use rss_transactional_messaging_postgres::{PgError, PgTransactionFault};

async fn claim(
    caller: &Caller,
    s: Scope,
    coord: Coordinate,
    id: ClaimId,
) -> Result<LocalTxAttempt<DirectClaim, PgError>> {
    let command = CommandId::parse("direct")?;
    caller
        .attempt(s, move |store, tx| {
            Box::pin(async move { store.claim_direct(tx, s, &command, coord, id).await })
        })
        .await
}

#[tokio::test]
async fn lost_claim_confirmation_recovers_original_issuance() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        let id = ClaimId::parse("0d9cdad2-218d-4b7e-b095-ec6bea72aa6e")?;
        db.caller.initialize(s, coord).await?;
        let original = db.caller.queue("direct", s, coord, direct()).await?;
        db.caller
            .runtime
            .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
        failed_as(
            claim(&db.caller, s, coord, id).await?,
            "commit-unknown",
            "direct claim",
        )?;
        let fresh = Caller::connect(db.pg, "device_runtime", DOMAIN, BatchLimit::default()).await?;
        let saved = fresh
            .load("direct", s)
            .await?
            .context("missing durable claim")?;
        assert_eq!(
            (saved.status(), saved.version(), saved.record().claim_id),
            (Status::Claimed, original.version() + 1, Some(id))
        );
        let at = saved
            .record()
            .dispatched_at
            .context("no durable dispatch time")?;
        let replay = claim(&fresh, s, coord, id).await?.into_result()?;
        assert_eq!(replay.dispatch_id_at(&saved, at), Some(id));
        assert_eq!(fresh.load("direct", s).await?, Some(saved));
        let other = ClaimId::parse("0d9cdad2-218d-4b7e-b095-ec6bea72aa6f")?;
        let failure = failed_as(
            claim(&fresh, s, coord, other).await?,
            "rolled-back",
            "different issuance accepted",
        )?;
        ensure!(
            failure.error().kind() == MessagingErrorKind::Conflict,
            "{failure}"
        );
        let report = DeviceReport {
            scope: s,
            command_id: original.spec().id().clone(),
            coordinate: coord,
            source: ReportSource::Direct(id),
            event: DeviceEvent::Received,
        };
        let accepted = fresh
            .attempt(s, move |st, tx| {
                Box::pin(async move { st.report(tx, &report).await })
            })
            .await?
            .into_result()?;
        assert_eq!(accepted.outcome, Outcome::Advanced);
        let received = fresh
            .load("direct", s)
            .await?
            .context("missing received command")?;
        assert_eq!(received.status(), Status::Received);
        assert_eq!(replay.dispatch_id_at(&received, at), None);
        let dispatches: i64 =
            sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox")
                .fetch_one(&db.owner)
                .await?;
        assert_eq!(dispatches, 0);
        fresh.runtime.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn stale_authority_cannot_claim_a_current_command() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let old = Coordinate::new(1, 1)?;
        let current = Coordinate::new(1, 2)?;
        let c = &db.caller;
        c.initialize(s, old).await?;
        c.attempt(s, move |st, tx| {
            Box::pin(async move { st.advance(tx, s, old, current).await })
        })
        .await?
        .into_result()?;
        let before = c.queue("direct", s, current, direct()).await?;
        let issuance = ClaimId::parse("0d9cdad2-218d-4b7e-b095-ec6bea72aa6f")?;
        let failure = failed_as(
            claim(c, s, old, issuance).await?,
            "rolled-back",
            "stale direct claim",
        )?;
        ensure!(
            failure.error().kind() == MessagingErrorKind::OwnershipLost,
            "{failure}"
        );
        assert_eq!(c.load("direct", s).await?, Some(before));
        Ok(())
    })
    .await
}
