//! Exact, read-only evidence for an original settlement. No lease token is retained.
use super::*;
use rss_transactional_messaging::transaction::LocalTxFailure;

/// A canonical Outbox failure and the original settlement's read-only recovery, when available.
#[derive(thiserror::Error)]
#[error("{attempt}")]
pub struct PgOutboxFailure {
    #[source]
    attempt: LocalTxFailure<OutboxFailure>,
    recovery: Option<PgOutboxRecovery>,
}
impl std::fmt::Debug for PgOutboxFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgOutboxFailure")
            .field("attempt", &self.attempt)
            .field("has_recovery", &self.recovery.is_some())
            .finish()
    }
}
impl PgOutboxFailure {
    pub(crate) fn new(
        attempt: LocalTxFailure<OutboxFailure>,
        recovery: Option<PgOutboxRecovery>,
    ) -> Self {
        Self { attempt, recovery }
    }
    /// The provider's original transaction result, never inferred from readback.
    pub const fn attempt(&self) -> &LocalTxFailure<OutboxFailure> {
        &self.attempt
    }
    /// Exact original settlement evidence; claim failures have no settlement to resolve.
    pub fn recovery(&self) -> Option<&PgOutboxRecovery> {
        self.recovery.as_ref()
    }
    /// Take both facts without losing the original failure when recovering its settlement.
    pub fn into_parts(self) -> (LocalTxFailure<OutboxFailure>, Option<PgOutboxRecovery>) {
        (self.attempt, self.recovery)
    }
}

/// Original settlement coordinates. This handle cannot claim, renew, or settle a message.
pub struct PgOutboxRecovery {
    runtime: Arc<PgRuntime>,
    message: OutboxMessage,
    seq: i64,
    attempt_id: String,
    dr_operation: Option<String>,
    expected: OutboxDisposition,
}
impl PgOutboxRecovery {
    /// The original authored identity, independent of the current database state.
    pub fn message(&self) -> &OutboxMessage {
        &self.message
    }
    /// Original requested disposition, independent of the current durable state.
    pub fn disposition(&self) -> OutboxDisposition {
        self.expected
    }
}
impl<R> PgOutboxStore<R> {
    /// Capture a readback coordinate before consuming the original claim.
    pub(super) fn capture_recovery(
        &self,
        claim: &PgOutboxClaim,
        expected: OutboxDisposition,
    ) -> PgOutboxRecovery {
        PgOutboxRecovery {
            runtime: self.writer.runtime.clone(),
            message: OutboxMessage::new(claim.binding, &claim.message),
            seq: claim.fence.seq,
            attempt_id: claim.attempt_id.clone(),
            dr_operation: claim.fence.dr_operation.clone(),
            expected,
        }
    }

    /// Confirm only the requested terminal disposition for the original source generation.
    /// Missing, changed, pending, redriven, and retry states provide no terminal proof.
    pub async fn resolve_settlement(
        &self,
        recovery: &PgOutboxRecovery,
        deadline: OperationDeadline,
    ) -> LocalTxAttempt<Option<OutboxDisposition>, PgError> {
        if !Arc::ptr_eq(&self.writer.runtime, &recovery.runtime)
            || self.writer.domain != recovery.message.domain
        {
            return LocalTxAttempt::not_started(PgError::invariant());
        }
        self.writer.runtime.local_tx_with_context(recovery.message.binding, deadline, recovery,
            |recovery, tx| Box::pin(async move {
                let row = sqlx::query("SELECT domain,message_id,fingerprint,status,source_corrupt,projected_group,attempt_id::text,settlement_disposition FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND seq=$2")
                    .bind(recovery.message.binding.tenant().to_string()).bind(recovery.seq)
                    .fetch_optional(&mut *tx.connection).await?;
                let Some(row) = row else { return Ok(None); };
                if row.try_get::<&str,_>("domain")? != recovery.message.domain.as_str()
                    || row.try_get::<&str,_>("message_id")? != recovery.message.id.as_str()
                    || row.try_get::<bool,_>("source_corrupt")?
                    || fingerprint(row.try_get("fingerprint")?)? != recovery.message.fingerprint {
                    return Err(PgError::invariant());
                }
                let row = if let Some(operation) = &recovery.dr_operation {
                    let row = sqlx::query("SELECT status,fingerprint,projected_group,attempt_id::text,settlement_disposition FROM rss_transactional_messaging.local_projection_dr_status($1::uuid,$2,$3::uuid)")
                        .bind(recovery.message.binding.tenant().to_string()).bind(recovery.seq).bind(operation)
                        .fetch_optional(&mut *tx.connection).await?;
                    let Some(row) = row else { return Ok(None); };
                    if fingerprint(row.try_get("fingerprint")?)? != recovery.message.fingerprint { return Err(PgError::invariant()); }
                    row
                } else {
                    row
                };
                let expected = match recovery.expected {
                    OutboxDisposition::Published => "published",
                    OutboxDisposition::DeadLetter => "dead_letter",
                    OutboxDisposition::Retry => return Ok(None),
                };
                if row.try_get::<Option<&str>, _>("attempt_id")? != Some(recovery.attempt_id.as_str())
                    || row.try_get::<Option<&str>, _>("settlement_disposition")? != Some(expected)
                    || row.try_get::<Option<&str>, _>("projected_group")?.is_some() {
                    return Ok(None);
                }
                let status: &str = row.try_get("status")?;
                let matches = match recovery.expected {
                    OutboxDisposition::Published => status == if recovery.dr_operation.is_some() { "completed" } else { "published" },
                    OutboxDisposition::DeadLetter => status == if recovery.dr_operation.is_some() { "blocked" } else { "dead_letter" },
                    OutboxDisposition::Retry => false,
                };
                Ok(matches.then_some(recovery.expected))
            })).await
    }
}
