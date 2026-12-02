/* rss-ci
[[risk_group]]
id = "audit.messaging"
owner_package = "rss-audit-postgres"
no_default_features = true
features = ["messaging"]
inputs = ["src/messaging.rs"]
workspace_inputs = ["tests/ledger-postgres-integration/tests/support/pg_roles.rs", "tests/ledger-postgres-integration/tests/support/pg_message_owner.rs"]

[[risk_group]]
id = "audit.messaging"
owner_package = "rss-audit-postgres"
no_default_features = true
features = ["ledger","messaging"]
inputs = ["src/messaging.rs"]
workspace_inputs = ["tests/ledger-postgres-integration/tests/support/pg_roles.rs", "tests/ledger-postgres-integration/tests/support/pg_message_owner.rs"]
*/
#[path = "../../fixtures/message_fence.rs"]
pub mod message_fence;
#[path = "../../ledger-postgres-integration/tests/support/pg_message_owner.rs"]
pub mod message_owner;
#[path = "../../ledger-postgres-integration/tests/support/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
pub mod support;

use message_owner::{deadline, execution};
use rss_audit_core::PreparedAuditV1;
use rss_audit_postgres::{Integrity, PgAudit};
use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
use rss_request_context::TenantId;
use rss_transactional_messaging::{
    inbox::{ConsumerGroup, IdempotencyDisposition, InboxStore},
    message::*,
    observability::TransactionalMessagingTransactionStatus as Status,
    policy::{LeaseRenewalPolicy, OperationDeadline},
    transaction::*,
};
use rss_transactional_messaging_postgres::*;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
struct Effect {
    capacity: rss_audit_postgres::WriteBudget,
    integrity: Integrity,
    request: PreparedAuditV1,
    reject: bool,
}
impl PgConsumerEffect<Vec<u8>> for Effect {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        _: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        rss_audit_postgres::lock_head_in(tx, &self.integrity)
            .await
            .map_err(PgConsumerEffectFailure::infrastructure)?;
        self.capacity
            .append_in(tx, &self.integrity, &self.request)
            .await
            .map_err(PgConsumerEffectFailure::infrastructure)?;
        let id = self.request.identity().event_id().as_str().to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.business_changes VALUES ($1)")
                    .bind(id)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        if self.reject {
            Err(PgConsumerEffectFailure::infrastructure(
                std::io::Error::other("fixture business rejection"),
            ))
        } else {
            Ok(TerminalDisposition::Succeeded)
        }
    }
}
struct Validator;
impl IngressValidator<Vec<u8>> for Validator {
    fn validate(
        &self,
        challenge: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        // Explicit fixture authority; production source authentication remains host-owned.
        Ok(challenge
            .verified(execution().map_err(|_| EnvelopeValidationFailure::MalformedIdentity)?))
    }
}
fn message(id: &str, payload: Vec<u8>) -> anyhow::Result<MessageEnvelope<Vec<u8>>> {
    Ok(MessageEnvelope::new(
        MessageId::parse(id)?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                TenantId::parse(pg::TENANT)?,
                Timepoint::try_from(1_i64)?,
                MessagingDomain::parse("audit-test")?,
                MessageRoute::parse("recorded")?,
                ContractIdentity::new(
                    ContractId::parse("audit-fixture.recorded")?,
                    ContractVersion::from_major(1)?,
                    SchemaDigest::parse(&format!("sha256:{}", "a".repeat(64)))?,
                ),
            ),
            MessageMetadataExtensions::default(),
        ),
        payload,
    ))
}

async fn claim_inbox(
    inbox: &PgInboxStore,
    binding: &VerifiedConsumerBinding,
) -> anyhow::Result<IdempotencyDisposition<PgInboxClaim>> {
    let permit = inbox
        .reserve_claim(binding.execution(), binding.identity(), deadline()?)?
        .acquire()
        .await?;
    Ok(inbox.claim(permit).await?)
}

#[tokio::test]
async fn original_receipt_and_audit_share_commit_rollback_and_unknown_recovery()
-> anyhow::Result<()> {
    #[cfg(feature = "ledger")]
    let (schemas, integrity) = (
        &[support::AUDIT, support::LEDGER][..],
        support::integrity()?,
    );
    #[cfg(not(feature = "ledger"))]
    let (schemas, integrity) = (&[support::AUDIT][..], Integrity::Plain);
    pg::prove_with(schemas, message_owner::install, async |db| {
        run(db, integrity).await
    })
    .await
}

async fn run(db: &pg::Database, integrity: Integrity) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = support::control(&cancel)?;
    let store = PgAudit::new(db.writer.clone(), integrity.clone(), support::budget()?, &c).await?;
    let runtime = message_owner::connect(db).await?;
    let inbox = PgInboxStore::new(
        runtime.clone(),
        LeaseRenewalPolicy::from_ttl(Duration::from_secs(30))?,
    )?;
    let msg = MessageProof {
        db,
        runtime: &runtime,
        inbox: &inbox,
        store: &store,
        integrity: &integrity,
    };
    for (id, status) in [
        ("commit", Status::Committed),
        ("rollback", Status::InfrastructureTransient),
        ("unknown", Status::CommitUnknown),
    ] {
        msg.exercise(id, status).await?;
    }
    assert_eq!(
        pg::count(&db.admin, "SELECT count(*) FROM rss_audit.records").await?,
        2
    );
    runtime.close().await;
    Ok(())
}

struct MessageProof<'a> {
    db: &'a pg::Database,
    runtime: &'a std::sync::Arc<PgRuntime>,
    inbox: &'a PgInboxStore,
    store: &'a PgAudit,
    integrity: &'a Integrity,
}
impl MessageProof<'_> {
    async fn exercise(&self, id: &str, status: Status) -> anyhow::Result<()> {
        let record = support::record(pg::TENANT, id, b"exact")?;
        let message = message(id, record.canonical_bytes().to_vec())?;
        let meta = message.metadata();
        let route = SubscriptionIdentity::new(
            meta.domain().clone(),
            meta.route().clone(),
            meta.contract().clone(),
        );
        let binding = verify_ingress(
            &Validator,
            ConsumerGroup::parse("audit-test")?,
            &route,
            &message,
        )
        .map_err(|_| anyhow::anyhow!("fixture ingress rejected"))?;
        let IdempotencyDisposition::Acquired(claim) = claim_inbox(self.inbox, &binding).await?
        else {
            anyhow::bail!("expected new claim")
        };
        let rolled_back = status == Status::InfrastructureTransient;
        if status == Status::CommitUnknown {
            self.runtime
                .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
        }
        let result = PgConsumerTx::receipt_only(
            self.runtime.clone(),
            Effect {
                capacity: support::budget()?,
                integrity: self.integrity.clone(),
                request: record.clone(),
                reject: rolled_back,
            },
        )
        .execute(&claim, &message, binding.receipt_intent(), deadline()?)
        .await;
        assert_eq!(result.status(), status);
        let receipt = self
            .inbox
            .read_terminal(execution()?, binding.identity(), deadline()?)
            .await?;
        assert_eq!(receipt.is_some(), !rolled_back);
        if let Some(receipt) = receipt {
            binding
                .validate_terminal(receipt)
                .map_err(|_| anyhow::anyhow!("receipt identity mismatch"))?;
        }
        self.durable_facts(id, &record, &binding, rolled_back).await
    }
    async fn durable_facts(
        &self,
        id: &str,
        record: &PreparedAuditV1,
        binding: &VerifiedConsumerBinding,
        rolled_back: bool,
    ) -> anyhow::Result<()> {
        let effects: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.business_changes WHERE id=$1")
                .bind(id)
                .fetch_one(&self.db.admin)
                .await?;
        assert_eq!(effects, i64::from(!rolled_back));
        let row:Option<(i64,Option<i64>,Vec<u8>)>=sqlx::query_as("SELECT position,ledger_sequence,canonical FROM rss_audit.records WHERE source_id='message' AND event_id=$1 AND tenant_id=$2::uuid")
                .bind(id).bind(pg::TENANT).fetch_optional(&self.db.admin).await?;
        assert_eq!(row.is_some(), !rolled_back);
        #[cfg(feature = "ledger")]
        {
            let links:Vec<i64>=sqlx::query_scalar("SELECT seq FROM rss_ledger.entries WHERE tenant_id=$1::uuid AND chain_id='rss.audit.v1' AND record_id=$2")
                    .bind(pg::TENANT).bind(format!("v1:message:{id}")).fetch_all(&self.db.admin).await?;
            assert_eq!(links.len(), usize::from(!rolled_back));
            assert_eq!(links.as_slice(), row.as_ref().and_then(|r| r.1).as_slice());
        }
        if let Some((position, sequence, bytes)) = row {
            self.check_replay(record, binding, position, sequence, &bytes)
                .await?;
        }
        Ok(())
    }

    async fn check_replay(
        &self,
        record: &PreparedAuditV1,
        binding: &VerifiedConsumerBinding,
        position: i64,
        sequence: Option<i64>,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        let cancel = CancellationToken::new();
        let control = support::control(&cancel)?;
        let replay = support::committed(self.store.append(record, &control).await)?;
        assert!(!replay.inserted());
        assert_eq!(bytes, record.canonical_bytes());
        assert_eq!(replay.record().position(), u64::try_from(position)?);
        assert_eq!(
            replay.record().ledger_sequence(),
            sequence.map(u64::try_from).transpose()?
        );
        assert!(matches!(
            claim_inbox(self.inbox, binding).await?,
            IdempotencyDisposition::Terminal(_)
        ));
        Ok(())
    }
}
