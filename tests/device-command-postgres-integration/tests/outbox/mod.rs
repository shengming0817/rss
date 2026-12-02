use super::support::*;
use anyhow::{Result, ensure};
use rss_device_command::*;
use rss_transactional_messaging::{
    error::MessagingErrorKind, outbox::OutboxWriter, policy::OperationDeadline,
};
use rss_transactional_messaging_postgres::PgTransactionFault;
use std::time::Duration;

async fn outbox_count(db: &Db<'_>, id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2").bind(TENANT).bind(id).fetch_one(&db.owner).await?)
}
#[tokio::test]
async fn append_conflict_rolls_back_staged_command() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(s, coord).await?;
        let original = message("dispatch", s, DOMAIN, b"original")?;
        let fingerprint = original.fingerprint();
        let writer = db.caller.writer.clone();
        db.caller
            .attempt(s, move |_, tx| {
                Box::pin(async move { Ok(writer.append(tx, original).await?) })
            })
            .await?
            .into_result()?;
        let intent = spec("original-command", s, coord)?;
        let conflict = message("dispatch", s, DOMAIN, b"conflict")?;
        let result = db
            .caller
            .attempt(s, move |st, tx| {
                Box::pin(async move { st.queue(tx, intent, Delivery::Outbox(conflict)).await })
            })
            .await?;
        ensure!(
            result.fold(
                |_| false,
                |_| false,
                |e| e.kind() == MessagingErrorKind::Conflict,
                |_| false,
                |_| false,
                |_| false
            ),
            "conflict did not roll back"
        );
        assert_eq!(db.caller.load("original-command", s).await?, None);
        assert_eq!(outbox_count(db, "dispatch").await?, 1);
        let writer = db.caller.writer.clone();
        let domain = rss_transactional_messaging::message::MessagingDomain::parse(DOMAIN)?;
        let id = rss_transactional_messaging::message::MessageId::parse("dispatch")?;
        assert!(
            !db.caller
                .attempt(s, move |_, tx| Box::pin(async move {
                    writer.is_published(tx, &domain, &id, fingerprint).await
                }))
                .await?
                .into_result()?
        );
        Ok(())
    })
    .await
}
#[tokio::test]
async fn unknown_enqueue_resolves_both_outcomes_by_original_identity() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(s, coord).await?;
        for (id, fault, landed) in [
            ("committed", PgTransactionFault::CommitUnknownAfterAck, true),
            ("absent", PgTransactionFault::CommitPending, false),
        ] {
            let delivery = || -> Result<Delivery> {
                Ok(Delivery::Outbox(message(id, s, DOMAIN, b"immutable")?))
            };
            let intent = spec(id, s, coord)?;
            let msg = delivery()?;
            let st = db.caller.store.clone();
            db.caller.runtime.inject_next_transaction_fault(fault);
            let outcome = db
                .caller
                .runtime
                .local_tx(
                    binding(s)?,
                    OperationDeadline::from_remaining(Duration::from_secs(1)),
                    move |tx| Box::pin(async move { st.queue(tx, intent, msg).await }),
                )
                .await;
            ensure!(
                outcome.fold(
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| true,
                    |_| false
                ),
                "expected CommitUnknown for {id}"
            );
            let fresh =
                Caller::connect(db.pg, "device_runtime", DOMAIN, BatchLimit::default()).await?;
            let before = fresh.load(id, s).await?;
            assert_eq!(before.is_some(), landed);
            assert_eq!(outbox_count(db, id).await?, i64::from(landed));
            let recovered = fresh.queue(id, s, coord, delivery()?).await?;
            if let Some(before) = before {
                assert_eq!(before, recovered);
            }
            assert_eq!(fresh.load(id, s).await?, Some(recovered.clone()));
            assert_eq!(recovered.record().delivery, delivery()?.identity());
            assert_eq!(outbox_count(db, id).await?, 1);
            fresh.runtime.close().await;
        }
        Ok(())
    })
    .await
}
