//! Exact, read-only evidence for an original settlement. No lease token is retained.
use super::*;

/// Original settlement coordinates. This handle cannot claim, renew, or settle a message.
pub struct PgOutboxRecovery {
    runtime: Arc<PgRuntime>,
    message: OutboxMessage,
    seq: i64,
    version: i64,
    dr_operation: Option<String>,
    expected: OutboxDisposition,
}
impl PgOutboxRecovery {
    /// The original authored identity, independent of the current database state.
    pub fn message(&self) -> &OutboxMessage {
        &self.message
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
            version: claim.recovery_version,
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
                let row = sqlx::query("SELECT domain,message_id,fingerprint,status,source_corrupt,projected_group,recovery_version FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND seq=$2")
                    .bind(recovery.message.binding.tenant().to_string()).bind(recovery.seq)
                    .fetch_optional(&mut *tx.connection).await?;
                let Some(row) = row else { return Ok(None); };
                if row.try_get::<&str,_>("domain")? != recovery.message.domain.as_str()
                    || row.try_get::<&str,_>("message_id")? != recovery.message.id.as_str()
                    || row.try_get::<bool,_>("source_corrupt")?
                    || fingerprint(row.try_get("fingerprint")?)? != recovery.message.fingerprint {
                    return Err(PgError::invariant());
                }
                let (status, blocked) = if let Some(operation) = &recovery.dr_operation {
                    let row = sqlx::query("SELECT status,fingerprint,block_reason,projected_group FROM rss_transactional_messaging.local_projection_dr_status($1::uuid,$2,$3::uuid)")
                        .bind(recovery.message.binding.tenant().to_string()).bind(recovery.seq).bind(operation)
                        .fetch_optional(&mut *tx.connection).await?;
                    let Some(row) = row else { return Ok(None); };
                    if fingerprint(row.try_get("fingerprint")?)? != recovery.message.fingerprint { return Err(PgError::invariant()); }
                    if row.try_get::<Option<&str>, _>("projected_group")?.is_some() { return Ok(None); }
                    (row.try_get::<String,_>("status")?, row.try_get::<Option<String>,_>("block_reason")?)
                } else {
                    let expected_version = match recovery.expected {
                        OutboxDisposition::DeadLetter => recovery.version.checked_add(1),
                        _ => Some(recovery.version),
                    };
                    if Some(row.try_get::<i64, _>("recovery_version")?) != expected_version { return Ok(None); }
                    if row.try_get::<Option<&str>, _>("projected_group")?.is_some() { return Ok(None); }
                    (row.try_get::<String,_>("status")?, None)
                };
                let matches = match recovery.expected {
                    OutboxDisposition::Published => status == if recovery.dr_operation.is_some() { "completed" } else { "published" },
                    OutboxDisposition::DeadLetter => if recovery.dr_operation.is_some() {
                        status == "blocked" && blocked.as_deref() == Some("permanent_publish_failure")
                    } else { status == "dead_letter" },
                    OutboxDisposition::Retry => false,
                };
                Ok(matches.then_some(recovery.expected))
            })).await
    }
}
