use crate::pg_clock::TestClock;
use rss_audit_core::*;
use rss_audit_postgres::{Committed, Control, Error, WriteBudget};
use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
use rss_request_context::{Deadline, TenantId};
use rss_transactional_messaging::transaction::LocalTxAttempt;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
pub const AUDIT: (&str, &str) = ("rss_audit", rss_audit_postgres::MIGRATION_SQL);
#[cfg(feature = "ledger")]
pub const LEDGER: (&str, &str) = ("rss_ledger", rss_ledger_postgres::MIGRATION_SQL);
pub fn budget() -> Result<WriteBudget, Error> {
    WriteBudget::new(1024, 8 << 20, 32 << 20)
}
pub fn control(cancel: &CancellationToken) -> anyhow::Result<Control<'_, TestClock>> {
    let cutoff = Deadline::from_timeout(&TestClock, Duration::from_secs(20))?;
    Ok(Control::new(&TestClock, cutoff, cutoff, cancel))
}
#[cfg(feature = "ledger")]
pub fn integrity() -> anyhow::Result<rss_audit_postgres::Integrity> {
    Ok(rss_audit_postgres::Integrity::Ledger(std::sync::Arc::new(
        rss_ledger::Authenticator::new(rss_ledger::KeyId::parse("test-key")?, vec![42; 32])?,
    )))
}
pub fn record(tenant: &str, id: &str, bytes: &[u8]) -> anyhow::Result<PreparedAuditV1> {
    Ok(prepare(
        event(TenantId::parse(tenant)?, "message", id, bytes.to_vec())?,
        Timepoint::try_from(456_i64)?,
    )?)
}
pub fn event(
    tenant: TenantId,
    source: &str,
    id: &str,
    payload: Vec<u8>,
) -> anyhow::Result<AuditEventV1> {
    Ok(AuditEventV1::new(
        RecordIdentity::new(
            tenant,
            SourceIdentity::new(
                SourceId::parse(source)?,
                SourceContract::new(
                    ContractId::parse("fixture.operation")?,
                    ContractVersion::from_major(1)?,
                    SchemaDigest::parse(
                        "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                    )?,
                ),
            ),
            EventId::parse(id)?,
        ),
        EventFacts::new(
            ActorRef::new(ActorKind::parse("user")?, ActorId::parse("actor")?),
            Action::parse("updated")?,
            ResourceRef::new(
                ResourceKind::parse("device")?,
                ResourceId::parse("resource")?,
            ),
            Outcome::Succeeded,
            Timepoint::try_from(123_i64)?,
        ),
        EventContext::new(
            Coordinates::new(None, None, None),
            AuditPayload::new(payload)?,
        ),
    ))
}

pub fn committed<T, E>(attempt: LocalTxAttempt<Committed<T>, E>) -> Result<T, E> {
    attempt.fold(|v| Ok(v.into_value()), Err, Err, Err, Err, Err)
}
