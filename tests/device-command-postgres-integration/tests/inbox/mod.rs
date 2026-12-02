use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;
use rss_examples::device_command::compose::{ReportDecoder, ReportEffect};
use rss_transactional_messaging::{
    fence::ExecutionBinding, inbox::*, message::*,
    observability::TransactionalMessagingTransactionStatus as TxStatus, policy::LeaseRenewalPolicy,
    transaction::*,
};
use rss_transactional_messaging_postgres::{PgConsumerTx, PgInboxStore, PgTransactionFault};
use std::time::Duration;
struct Bound(ExecutionBinding);
impl IngressValidator<Vec<u8>> for Bound {
    fn validate(
        &self,
        input: IngressChallenge<'_, Vec<u8>>,
    ) -> std::result::Result<VerifiedIngress, EnvelopeValidationFailure> {
        Ok(input.verified(self.0))
    }
}
struct Decoder {
    scope: Scope,
    current: Coordinate,
    stale: Coordinate,
    command: CommandId,
}
impl ReportDecoder for Decoder {
    fn decode(&self, msg: &MessageEnvelope<Vec<u8>>) -> Result<DeviceReport, RejectKind> {
        let (coordinate, event) = match msg.payload().as_slice() {
            b"effect" => (
                self.current,
                DeviceEvent::Reported(StateDigest::from_bytes([7; 32])),
            ),
            b"receipt" => (self.current, DeviceEvent::Received),
            b"stale" => (self.stale, DeviceEvent::Received),
            _ => return Err(RejectKind::Permanent),
        };
        Ok(DeviceReport {
            scope: self.scope,
            coordinate,
            event,
            source: ReportSource::Outbox,
            command_id: self.command.clone(),
        })
    }
}
async fn deliver(
    c: &Caller,
    s: Scope,
    bytes: &[u8],
    fault: Option<PgTransactionFault>,
) -> Result<(Option<TxStatus>, Option<TerminalDisposition>)> {
    let m = message(std::str::from_utf8(bytes)?, s, DOMAIN, bytes)?;
    let envelope = m.envelope();
    let meta = envelope.metadata();
    let verified = verify_ingress(
        &Bound(binding(s)?),
        ConsumerGroup::parse("reports")?,
        &SubscriptionIdentity::new(
            meta.domain().clone(),
            meta.route().clone(),
            meta.contract().clone(),
        ),
        envelope,
    )
    .map_err(|_| anyhow::anyhow!("invalid fixture ingress"))?;
    let inbox = PgInboxStore::new(
        c.runtime.clone(),
        LeaseRenewalPolicy::from_ttl(Duration::from_secs(30))?,
    )?;
    let permit = inbox
        .reserve_claim(verified.execution(), verified.identity(), deadline())?
        .acquire()
        .await?;
    let claim = match inbox.claim(permit).await? {
        IdempotencyDisposition::Terminal(r) => {
            return Ok((
                None,
                Some(
                    verified
                        .validate_terminal(r)
                        .map_err(|_| anyhow::anyhow!("duplicate identity mismatch"))?
                        .disposition(),
                ),
            ));
        }
        IdempotencyDisposition::Acquired(claim) => claim,
        _ => anyhow::bail!("report still leased"),
    };
    let decoder = Decoder {
        scope: s,
        current: Coordinate::new(1, 2)?,
        stale: Coordinate::new(1, 1)?,
        command: CommandId::parse("apply")?,
    };
    let tx = PgConsumerTx::receipt_only(
        c.runtime.clone(),
        ReportEffect {
            store: c.store.clone(),
            decoder,
        },
    );
    let mut cutoff = deadline();
    if let Some(fault) = fault {
        cutoff = rss_transactional_messaging::policy::OperationDeadline::from_remaining(
            Duration::from_secs(1),
        );
        c.runtime.inject_next_transaction_fault(fault);
    }
    let status = tx
        .execute(&claim, envelope, verified.receipt_intent(), cutoff)
        .await
        .status();
    let receipt = inbox
        .read_terminal(verified.execution(), verified.identity(), deadline())
        .await?;
    let disposition = receipt
        .map(|r| {
            verified
                .validate_terminal(r)
                .map(|r| r.disposition())
                .map_err(|_| anyhow::anyhow!("foreign terminal receipt"))
        })
        .transpose()?;
    if disposition.is_none()
        && matches!(status, TxStatus::HandlerTransient | TxStatus::CommitUnknown)
    {
        inbox.release(claim, deadline()).await?;
    }
    Ok((Some(status), disposition))
}

#[tokio::test]
async fn effect_and_terminal_receipt_share_commit_and_redelivery() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let c = &db.caller;
        c.initialize(s, Coordinate::new(1, 2)?).await?;
        c.queue(
            "apply",
            s,
            Coordinate::new(1, 2)?,
            Delivery::Outbox(message("issue", s, DOMAIN, b"issue")?),
        )
        .await?;
        publish(c, s, DOMAIN, 1).await?;
        let initial = c
            .exact(s, &["apply"])
            .await?
            .pop()
            .flatten()
            .context("no published command")?;
        assert_eq!(initial.status(), Status::Published);
        assert_eq!(
            deliver(c, s, b"effect", None).await?,
            (Some(TxStatus::HandlerTransient), None)
        );
        assert_eq!(
            deliver(c, s, b"stale", None).await?,
            (
                Some(TxStatus::Committed),
                Some(TerminalDisposition::Rejected(RejectKind::Permanent))
            )
        );
        assert_eq!(c.load("apply", s).await?, Some(initial.clone()));
        assert_eq!(
            deliver(c, s, b"receipt", None).await?,
            (
                Some(TxStatus::Committed),
                Some(TerminalDisposition::Succeeded)
            )
        );
        let received = c
            .load("apply", s)
            .await?
            .context("missing received command")?;
        assert_eq!(received.status(), Status::Received);
        assert_eq!(
            deliver(c, s, b"effect", Some(PgTransactionFault::CommitPending)).await?,
            (Some(TxStatus::CommitUnknown), None)
        );
        assert_eq!(c.load("apply", s).await?, Some(received));
        assert_eq!(
            deliver(
                c,
                s,
                b"effect",
                Some(PgTransactionFault::CommitUnknownAfterAck)
            )
            .await?,
            (
                Some(TxStatus::CommitUnknown),
                Some(TerminalDisposition::Succeeded)
            )
        );
        let applied = c.load("apply", s).await?.context("missing effect")?;
        ensure!(
            applied.status() == Status::Applied && applied.version() == initial.version() + 2,
            "effect not committed once"
        );
        assert_eq!(
            deliver(c, s, b"effect", None).await?,
            (None, Some(TerminalDisposition::Succeeded))
        );
        assert_eq!(c.load("apply", s).await?, Some(applied));
        Ok(())
    })
    .await
}
