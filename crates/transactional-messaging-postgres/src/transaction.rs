//! Shared transaction kernel adapted from baseline cotx/settlement.rs.
use crate::PgConfig;
use futures::future::BoxFuture;
use rss_redact::RedactedSource;
use rss_request_context::TenantId;
use rss_request_context::{Clock, Deadline, ExecutionTimer, SharedExecutionTimer};
use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    policy::{OperationDeadline, within},
    transaction::{LocalTxAttempt, LocalTxDeadlineStage},
};
use sqlx::{
    Connection as _, PgConnection, PgPool, Postgres, Transaction, pool::PoolConnection,
    postgres::PgPoolOptions,
};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

/// Closed, non-sensitive storage-contract diagnostic returned by the live catalog probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PgStorageContractFailure {
    /// Version or retention policy do not match this adapter.
    Policy,
    /// Runtime role isolation do not match this adapter.
    RuntimeRole,
    /// Relay role posture do not match this adapter.
    RelayRole,
    /// Column types or nullability do not match this adapter.
    Columns,
    /// Constraint definitions or unique keys do not match this adapter.
    Constraints,
    /// Column defaults or generated identity do not match this adapter.
    Defaults,
    /// Runtime table, sequence, schema or ownership permissions do not match this adapter.
    RuntimeAcl,
    /// Relay table, sequence or schema permissions do not match this adapter.
    RelayAcl,
    /// Row-security policy descriptors do not match this adapter.
    RlsPolicy,
    /// Definer ownership, search path or execution permissions do not match this adapter.
    Functions,
}
impl PgStorageContractFailure {
    /// Stable diagnostic label, never containing database identities or provider text.
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::RuntimeRole => "runtime_role",
            Self::RelayRole => "relay_role",
            Self::Columns => "columns",
            Self::Constraints => "constraints",
            Self::Defaults => "defaults",
            Self::RuntimeAcl => "runtime_acl",
            Self::RelayAcl => "relay_acl",
            Self::RlsPolicy => "rls_policy",
            Self::Functions => "functions",
        }
    }
    fn from_label(label: &str) -> Option<Self> {
        match label {
            "policy" => Some(Self::Policy),
            "runtime_role" => Some(Self::RuntimeRole),
            "relay_role" => Some(Self::RelayRole),
            "columns" => Some(Self::Columns),
            "constraints" => Some(Self::Constraints),
            "defaults" => Some(Self::Defaults),
            "runtime_acl" => Some(Self::RuntimeAcl),
            "relay_acl" => Some(Self::RelayAcl),
            "rls_policy" => Some(Self::RlsPolicy),
            "functions" => Some(Self::Functions),
            _ => None,
        }
    }
}
/// Safely redacted PostgreSQL failures. Transaction outcome is carried separately.
#[derive(Debug, thiserror::Error)]
pub enum PgError {
    /// Archive domain failure, independent of transaction settlement certainty.
    #[cfg(feature = "recovery")]
    #[error(transparent)]
    Archive(#[from] rss_transactional_messaging_recovery::archive::Error),
    /// Recovery domain rejection; transaction outcome independently reports rollback certainty.
    #[cfg(feature = "recovery")]
    #[error(transparent)]
    Recovery(#[from] rss_transactional_messaging_recovery::Error),
    /// Authentication failed; credentials must be corrected before retrying.
    #[error("PostgreSQL authentication failed")]
    Authentication(#[source] RedactedSource),
    /// The configured database does not exist.
    #[error("PostgreSQL database is missing")]
    DatabaseMissing(#[source] RedactedSource),
    /// The current operation requires permissions absent from the effective role.
    #[error("PostgreSQL permission denied")]
    PermissionDenied(#[source] RedactedSource),
    /// Invalid connection identity or credentials.
    #[error("invalid PostgreSQL connection configuration")]
    InvalidConnectionConfig,
    /// Consumer effects require a separate connection for renewal.
    #[error("consumer renewal requires at least two PostgreSQL connections")]
    InsufficientRenewalCapacity,
    /// Invalid pool size.
    #[error("invalid PostgreSQL pool limits")]
    InvalidPoolLimits,
    /// A positive acquisition bound is required.
    #[error("invalid PostgreSQL acquire timeout")]
    InvalidAcquireTimeout,
    /// Lease must be positive whole milliseconds representable as PostgreSQL interval microseconds.
    #[error("invalid PostgreSQL lease duration")]
    InvalidLeaseDuration,
    /// Candidate scan budget must be between one and 1024 headers.
    #[error("invalid PostgreSQL Outbox candidate scan budget")]
    InvalidScanBudget,
    /// PostgreSQL statement and lock timeouts use signed 32-bit milliseconds.
    #[error("PostgreSQL operation timeout is not representable")]
    InvalidOperationTimeout,
    /// The locked Outbox head or its proposed corruption evidence could not be verified.
    #[error("PostgreSQL Outbox integrity evidence could not be verified")]
    OutboxIntegrity,
    /// Own schema or effective permissions do not match this adapter.
    #[error("incompatible transactional messaging storage contract: {}", .0.as_label())]
    IncompatibleStorageContract(PgStorageContractFailure),
    /// Own schema could not be inspected because required objects or permissions are absent.
    #[error("PostgreSQL storage contract probe failed")]
    StorageContractProbe(#[source] RedactedSource),
    /// A classified error with no raw provider text in its source chain.
    #[error("PostgreSQL operation failed: {}", .kind.as_label())]
    Operation {
        /// Stable classification.
        kind: MessagingErrorKind,
        /// Redacted provider diagnostic.
        #[source]
        source: RedactedSource,
    },
}

impl PgError {
    pub(crate) fn probe(source: sqlx::Error) -> Self {
        match Self::from(source) {
            Self::PermissionDenied(source) => Self::StorageContractProbe(source),
            Self::Operation {
                kind: MessagingErrorKind::Invariant,
                source,
            } => Self::StorageContractProbe(source),
            error => error,
        }
    }
    /// Stable error classification, independent from transaction settlement outcome.
    #[must_use]
    pub const fn kind(&self) -> MessagingErrorKind {
        match self {
            Self::Operation { kind, .. } => *kind,
            Self::OutboxIntegrity
            | Self::IncompatibleStorageContract(_)
            | Self::StorageContractProbe(_) => MessagingErrorKind::Invariant,
            _ => MessagingErrorKind::Permanent,
        }
    }
    pub(crate) fn classified<E: std::error::Error + Send + Sync + 'static>(
        kind: MessagingErrorKind,
        source: E,
    ) -> Self {
        Self::Operation {
            kind,
            source: RedactedSource::new(source),
        }
    }
    pub(crate) fn invariant() -> Self {
        Self::classified(
            MessagingErrorKind::Invariant,
            std::io::Error::other("invalid durable state"),
        )
    }
    pub(crate) fn lost() -> Self {
        Self::classified(
            MessagingErrorKind::OwnershipLost,
            std::io::Error::other("lease lost"),
        )
    }
    pub(crate) fn port(self) -> MessagingError {
        MessagingError::new(self.kind(), self)
    }
}
impl From<sqlx::Error> for PgError {
    fn from(source: sqlx::Error) -> Self {
        if let sqlx::Error::Database(error) = &source {
            match error.code().as_deref() {
                Some("28000" | "28P01") => {
                    return Self::Authentication(RedactedSource::new(source));
                }
                Some("PZ005") => {
                    tracing::warn!(reason = "outbox_integrity", "Outbox evidence check failed");
                    return Self::OutboxIntegrity;
                }
                Some("3D000") => return Self::DatabaseMissing(RedactedSource::new(source)),
                Some("42501") => return Self::PermissionDenied(RedactedSource::new(source)),
                _ => {}
            }
        }
        let kind = match &source {
            sqlx::Error::Io(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
                ) =>
            {
                MessagingErrorKind::Permanent
            }
            sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::WorkerCrashed => {
                MessagingErrorKind::Transient
            }
            // A closed pool never reopens; retrying against the same runtime cannot succeed.
            sqlx::Error::PoolClosed | sqlx::Error::Configuration(_) | sqlx::Error::Tls(_) => {
                MessagingErrorKind::Permanent
            }
            sqlx::Error::Database(error) => sqlstate_kind(error.code().as_deref()),
            _ => MessagingErrorKind::Invariant,
        };
        Self::classified(kind, source)
    }
}
fn sqlstate_kind(code: Option<&str>) -> MessagingErrorKind {
    match code {
        Some("28000" | "28P01" | "3D000" | "42501") => MessagingErrorKind::Permanent,
        Some("23505" | "23P01") => MessagingErrorKind::Conflict,
        Some("40001" | "40P01" | "55P03" | "57014") => MessagingErrorKind::Transient,
        Some(value)
            if value.starts_with("08")
                || value.starts_with("53")
                || value.starts_with("57")
                || value.starts_with("58") =>
        {
            MessagingErrorKind::Transient
        }
        Some(value) if value.starts_with("22") || value.starts_with("23") => {
            MessagingErrorKind::Permanent
        }
        Some("PZ001") => MessagingErrorKind::OwnershipLost,
        _ => MessagingErrorKind::Invariant,
    }
}
impl From<MessagingError> for PgError {
    fn from(source: MessagingError) -> Self {
        Self::classified(source.kind(), source)
    }
}

/// One private I/O watchdog and redacted phase diagnostic shared by all transaction owners.
pub(crate) async fn stage<T: Send, F>(
    timer: &SharedExecutionTimer,
    cutoff: Deadline,
    phase: LocalTxDeadlineStage,
    future: F,
) -> Result<T, PgError>
where
    F: Future<Output = Result<T, sqlx::Error>> + Send,
{
    let result = match within(timer, cutoff, |_| future).await {
        Ok(result) => result.map_err(PgError::from),
        Err(error) => Err(error.into()),
    };
    if let Err(error) = &result {
        tracing::warn!(phase = phase.as_label(), kind = error.kind().as_label(), error = ?error, "PostgreSQL transaction stage failed");
    }
    result
}

/// Shared bounded pool. A caller supplies a timer sharing the runtime's monotonic time domain.
pub struct PgRuntime {
    ordinary_slots: Arc<Semaphore>,
    pub(crate) pool: PgPool,
    pub(crate) storage: StorageIdentity,
    pub(crate) timer: SharedExecutionTimer,
    #[cfg(feature = "recovery")]
    pub(crate) projection_slots: tokio::sync::Semaphore,
    #[cfg(feature = "integration")]
    fault: std::sync::atomic::AtomicU8,
}

/// Integration-only transport uncertainty injected into the next acquired transaction.
#[cfg(feature = "integration")]
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum PgTransactionFault {
    /// Execute COMMIT but suppress its ACK from the transaction owner.
    CommitUnknownAfterAck = 1,
    /// Execute ROLLBACK but suppress its ACK from the transaction owner.
    RollbackFailedAfterAck = 2,
    /// Hold COMMIT pending until the shared deadline or cancellation drops it.
    CommitPending = 3,
    /// Commit is durable but the acknowledgement future never completes.
    CommitAcknowledgedPending = 4,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    Runtime,
    BodyMaintenance,
    Producer,
    Consumer,
    Recovery,
    #[cfg(feature = "recovery")]
    Dr,
    #[cfg(feature = "recovery")]
    Archive,
}

impl PgRuntime {
    /// The timer supplied by the host when opening this runtime.
    pub fn execution_timer(&self) -> &SharedExecutionTimer {
        &self.timer
    }

    /// Execute a fenced operation with the caller's original absolute cutoff.
    pub async fn local_tx_until<T: Send, F>(
        &self,
        binding: ExecutionBinding,
        cutoff: Deadline,
        operation: F,
    ) -> LocalTxAttempt<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut PgTransaction<'_>) -> BoxFuture<'a, Result<T, PgError>> + Send,
    {
        self.transaction_until(
            binding,
            cutoff,
            (),
            true,
            #[cfg(feature = "integration")]
            None,
            move |_, tx| operation(tx),
        )
        .await
    }

    /// Verify that a borrowed transaction is live and belongs to this exact runtime instance.
    /// No connection, pool, or transferable admission token is exposed.
    pub fn validate_transaction(&self, tx: &PgTransaction<'_>) -> Result<(), PgError> {
        tx.check_scope()?;
        if !tx.belongs_to(self) {
            return Err(PgError::invariant());
        }
        Ok(())
    }

    pub(crate) fn validate_binding(&self, binding: ExecutionBinding) -> Result<(), PgError> {
        if binding.storage() != self.storage {
            return Err(PgError::lost());
        }
        Ok(())
    }

    /// Connect and validate only this package's schema and effective permissions.
    pub async fn connect<C: ExecutionTimer + 'static>(
        config: PgConfig,
        timer: C,
        storage: StorageIdentity,
    ) -> Result<Self, PgError> {
        Self::connect_profile(config, timer, storage, Profile::Runtime).await
    }
    /// Connect a producer that only writes business state and appends/reads its tenant Outbox.
    /// Requires no Inbox privileges and rejects effective relay function EXECUTE grants.
    /// Schema, definer isolation, tenant RLS and execution fencing remain fully checked.
    pub async fn connect_producer<C: ExecutionTimer + 'static>(
        config: PgConfig,
        timer: C,
        storage: StorageIdentity,
    ) -> Result<Self, PgError> {
        Self::connect_profile(config, timer, storage, Profile::Producer).await
    }
    /// Connect a relay/Inbox consumer without permission to author Outbox messages.
    /// Producer function EXECUTE must also be absent from every SET-accessible role.
    pub async fn connect_consumer<C: ExecutionTimer + 'static>(
        config: PgConfig,
        timer: C,
        storage: StorageIdentity,
    ) -> Result<Self, PgError> {
        Self::connect_profile(config, timer, storage, Profile::Consumer).await
    }
    async fn check_outbox_storage(&self, cutoff: Deadline) -> Result<(), PgError> {
        let mut query = sqlx::query_scalar::<_, bool>(include_str!("outbox_storage_probe.sql"));
        for name in [
            "local_projection_dr_status",
            "outbox_candidates",
            "claim_outbox",
            "outbox_claim_window",
            "reclaim_published_bodies",
            "outbox_source_intact",
        ] {
            query = query.bind(crate::consumer_profile::function_body(
                crate::MIGRATION_SQL,
                name,
            )?);
        }
        let valid = within(&self.timer, cutoff, |_| query.fetch_one(&self.pool))
            .await?
            .map_err(PgError::probe)?;
        if !valid {
            return Err(PgError::IncompatibleStorageContract(
                PgStorageContractFailure::Functions,
            ));
        }
        Ok(())
    }

    async fn check_outbox_policy(&self, cutoff: Deadline) -> Result<(), PgError> {
        let mut query = sqlx::query_scalar::<_, bool>(include_str!("outbox_policy_probe.sql"));
        for name in [
            "protect_policy_change",
            "lock_outbox_policy",
            "outbox_policy_present",
            "settle_outbox",
            "archive_claim",
            "archive_purge",
        ] {
            query = query.bind(crate::consumer_profile::function_body(
                crate::MIGRATION_SQL,
                name,
            )?);
        }
        let valid = within(&self.timer, cutoff, |_| query.fetch_one(&self.pool))
            .await?
            .map_err(PgError::probe)?;
        if valid {
            Ok(())
        } else {
            let reason = PgStorageContractFailure::Policy;
            tracing::warn!(
                phase = "probe",
                reason = reason.as_label(),
                "PostgreSQL storage contract rejected"
            );
            Err(PgError::IncompatibleStorageContract(reason))
        }
    }

    pub(crate) async fn connect_profile<C: ExecutionTimer + 'static>(
        config: PgConfig,
        timer: C,
        storage: StorageIdentity,
        profile: Profile,
    ) -> Result<Self, PgError> {
        // Admission includes several catalog probes; do not multiply their inline state in
        // hosts composing multiple runtimes or running sequential admission damage scenarios.
        Box::pin(Self::open_profile(config, timer, storage, profile)).await
    }
    async fn open_profile<C: ExecutionTimer + 'static>(
        config: PgConfig,
        timer: C,
        storage: StorageIdentity,
        profile: Profile,
    ) -> Result<Self, PgError> {
        config.validate()?;
        let timer = SharedExecutionTimer::new(timer);
        let cutoff = Deadline::from_timeout(&timer, config.acquire_timeout)
            .map_err(|_| PgError::invariant())?;
        let pool = within(&timer, cutoff, |_| async {
            PgPoolOptions::new()
                .min_connections(config.min_connections)
                .max_connections(config.max_connections)
                .acquire_timeout(config.acquire_timeout)
                .test_before_acquire(true)
                .connect_with(config.connect_options())
                .await
        })
        .await??;
        let reserve = u32::from(
            matches!(profile, Profile::Runtime | Profile::Consumer) && config.max_connections > 1,
        );
        let runtime = Self {
            ordinary_slots: Arc::new(Semaphore::new((config.max_connections - reserve) as usize)),
            pool,
            storage,
            timer,
            #[cfg(feature = "recovery")]
            projection_slots: tokio::sync::Semaphore::new(
                config.max_connections.saturating_sub(1) as usize
            ),
            #[cfg(feature = "integration")]
            fault: std::sync::atomic::AtomicU8::new(0),
        };
        let probe_result: Result<(), PgError> = async {
            crate::fence::probe(&runtime, profile, cutoff).await?;
            runtime.check_relay_role(cutoff).await?;
            // Keep the additional catalog probe out of every caller's inline startup future.
            Box::pin(runtime.check_outbox_storage(cutoff)).await?;
            Box::pin(runtime.check_outbox_policy(cutoff)).await?;
            #[cfg(feature = "recovery")]
            if profile == Profile::Dr {
                return Ok(());
            }
            #[cfg(feature = "recovery")]
            if profile == Profile::Archive {
                crate::archive::check(
                    &runtime,
                    OperationDeadline::from_cutoff(cutoff, &runtime.timer),
                )
                .await?;
                return Ok(());
            }
            if profile == Profile::BodyMaintenance {
                return crate::body_maintenance::check(&runtime, cutoff).await;
            }
            let recovery_operator = profile == Profile::Recovery;
            let refresh_head = crate::consumer_profile::function_body(
                crate::MIGRATION_SQL,
                "refresh_outbox_head",
            )?;
            let failure = within(&runtime.timer, cutoff, |_| async {
                sqlx::query_scalar::<_, String>(include_str!("probe.sql"))
                    .bind(recovery_operator)
                    .bind(profile == Profile::Producer)
                    .bind(profile == Profile::Consumer)
                    .bind(refresh_head)
                    .fetch_optional(&runtime.pool)
                    .await
            })
            .await?
            .map_err(PgError::probe)?;
            if let Some(reason) = failure {
                let reason =
                    PgStorageContractFailure::from_label(&reason).ok_or_else(PgError::invariant)?;
                tracing::warn!(
                    phase = "probe",
                    reason = reason.as_label(),
                    "PostgreSQL storage contract rejected"
                );
                return Err(PgError::IncompatibleStorageContract(reason));
            }
            #[cfg(feature = "recovery")]
            if recovery_operator {
                crate::recovery::check(
                    &runtime,
                    true,
                    OperationDeadline::from_cutoff(cutoff, &runtime.timer),
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = probe_result {
            // SQLx close marks admissions closed synchronously, even if the remaining wait expires.
            let closing = runtime.pool.close();
            let _ = within(&runtime.timer, cutoff, |_| closing).await;
            return Err(error);
        }

        Ok(runtime)
    }

    // All public profiles share this definer, including those that skip the ordinary schema probe.
    async fn check_relay_role(&self, cutoff: Deadline) -> Result<(), PgError> {
        let valid = within(&self.timer, cutoff, |_| async {
            sqlx::query_scalar::<_, bool>(include_str!("relay_role.sql"))
                .fetch_one(&self.pool)
                .await
        })
        .await?
        .map_err(PgError::probe)?;
        if !valid {
            let reason = PgStorageContractFailure::RelayRole;
            tracing::warn!(
                phase = "probe",
                reason = reason.as_label(),
                "PostgreSQL storage contract rejected"
            );
            return Err(PgError::IncompatibleStorageContract(reason));
        }
        Ok(())
    }

    /// Execute one tenant-bound transaction under one cutoff, including settlement.
    ///
    /// Only acknowledged commit/rollback permits connection reuse. Dropped futures quarantine
    /// their connection; cancellation alone does not prove that effects were rolled back.
    pub async fn local_tx<T: Send, F>(
        &self,
        binding: ExecutionBinding,
        deadline: OperationDeadline,
        operation: F,
    ) -> LocalTxAttempt<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut PgTransaction<'_>) -> BoxFuture<'a, Result<T, PgError>> + Send,
    {
        self.local_tx_with_context(binding, deadline, (), move |_, tx| operation(tx))
            .await
    }

    /// Execute with application context reborrowed for the transaction. Context can contain
    /// non-static references; this retains the same single cutoff and settlement owner.
    pub async fn local_tx_with_context<T: Send, C: Send, F>(
        &self,
        binding: ExecutionBinding,
        deadline: OperationDeadline,
        context: C,
        operation: F,
    ) -> LocalTxAttempt<T, PgError>
    where
        F: for<'a> FnOnce(
                &'a mut C,
                &'a mut PgTransaction<'_>,
            ) -> BoxFuture<'a, Result<T, PgError>>
            + Send,
    {
        let cutoff = match self.cutoff(deadline) {
            Ok(value) => value,
            Err(error) => return LocalTxAttempt::not_started(error),
        };
        self.transaction_until(
            binding,
            cutoff,
            context,
            true,
            #[cfg(feature = "integration")]
            None,
            operation,
        )
        .await
    }

    pub(crate) fn cutoff(&self, deadline: OperationDeadline) -> Result<Deadline, PgError> {
        Deadline::from_timeout(&self.timer, deadline.timeout()).map_err(|_| PgError::invariant())
    }

    pub(crate) async fn transaction_until<T: Send, C: Send, F>(
        &self,
        binding: ExecutionBinding,
        cutoff: Deadline,
        context: C,
        lock: bool,
        #[cfg(feature = "integration")] injection: Option<TransactionInjection>,
        operation: F,
    ) -> LocalTxAttempt<T, PgError>
    where
        F: for<'a> FnOnce(
                &'a mut C,
                &'a mut PgTransaction<'_>,
            ) -> BoxFuture<'a, Result<T, PgError>>
            + Send,
    {
        self.transaction_with_access(
            binding,
            cutoff,
            context,
            lock,
            PoolAccess::Ordinary,
            #[cfg(feature = "integration")]
            injection,
            operation,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Private transaction kernel binds the connection admission, scope, and one absolute cutoff."
    )]
    pub(crate) async fn transaction_with_access<T: Send, C: Send, F>(
        &self,
        binding: ExecutionBinding,
        cutoff: Deadline,
        mut context: C,
        lock: bool,
        access: PoolAccess<'_>,
        #[cfg(feature = "integration")] injection: Option<TransactionInjection>,
        operation: F,
    ) -> LocalTxAttempt<T, PgError>
    where
        F: for<'a> FnOnce(
                &'a mut C,
                &'a mut PgTransaction<'_>,
            ) -> BoxFuture<'a, Result<T, PgError>>
            + Send,
    {
        if let Err(error) = self.validate_binding(binding) {
            return LocalTxAttempt::not_started(error);
        }
        let mut lease = match stage(
            &self.timer,
            cutoff,
            LocalTxDeadlineStage::Acquire,
            self.acquire_for_transaction(
                access,
                #[cfg(feature = "integration")]
                injection,
            ),
        )
        .await
        {
            Ok(value) => value,
            Err(error) => return LocalTxAttempt::not_started(error),
        };
        let mut transaction = match stage(
            &self.timer,
            cutoff,
            LocalTxDeadlineStage::Begin,
            lease.begin(),
        )
        .await
        {
            Ok(value) => value,
            Err(error) => return LocalTxAttempt::not_started(error),
        };
        let mut view = PgTransaction::new(transaction.connection(), binding, cutoff, self);
        let result = within(&self.timer, cutoff, |_| async {
            view.setup_context(lock).await?;
            let value = operation(&mut context, &mut view).await?;
            view.check_commit()?;
            Ok(value)
        })
        .await;
        let result = match result {
            Ok(result) => result,
            Err(error) => return LocalTxAttempt::commit_unknown(error.into()),
        };
        if cutoff
            .remaining(self.timer.now())
            .unwrap_or_default()
            .is_zero()
        {
            return LocalTxAttempt::commit_unknown(PgError::classified(
                MessagingErrorKind::DeadlineElapsed,
                std::io::Error::other("transaction deadline elapsed"),
            ));
        }
        match result {
            Ok(value) => match stage(
                &self.timer,
                cutoff,
                LocalTxDeadlineStage::Commit,
                transaction.commit(),
            )
            .await
            {
                Ok(()) => LocalTxAttempt::committed(value),
                Err(error) => LocalTxAttempt::commit_unknown(error),
            },
            Err(error) => match stage(
                &self.timer,
                cutoff,
                LocalTxDeadlineStage::Rollback,
                transaction.rollback(),
            )
            .await
            {
                Ok(()) => {
                    if matches!(
                        error,
                        PgError::Operation {
                            kind: MessagingErrorKind::OwnershipLost,
                            ..
                        }
                    ) {
                        LocalTxAttempt::fenced(error)
                    } else {
                        LocalTxAttempt::rolled_back(error)
                    }
                }
                Err(source) => LocalTxAttempt::rollback_failed(source),
            },
        }
    }

    /// Stop pool admission and wait for all pooled connections to be released and closed.
    ///
    /// Closing starts when this future is first polled. Existing transactions retain their
    /// settlement authority and deadlines; closing does not abort them. The host must stop
    /// admitting work and apply its shutdown budget around this future. Cancelling the wait
    /// leaves the pool closed, and another call can resume waiting. Repeated and concurrent
    /// calls are safe. Dropping the runtime is not a substitute for awaiting graceful close.
    pub async fn close(&self) {
        self.ordinary_slots.close();
        self.pool.close().await;
    }

    /// Whether pool admission has stopped, not whether graceful close has completed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.pool.is_closed()
    }

    /// Inject only into a fixture-owned runtime; concurrent transactions consume this once.
    #[cfg(feature = "integration")]
    pub fn inject_next_transaction_fault(&self, fault: PgTransactionFault) {
        self.fault
            .store(fault as u8, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) async fn ordinary_slot(&self) -> Result<OwnedSemaphorePermit, sqlx::Error> {
        self.ordinary_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| sqlx::Error::PoolClosed)
    }

    pub(crate) fn owns_slot(&self, permit: &OwnedSemaphorePermit) -> bool {
        Arc::ptr_eq(permit.semaphore(), &self.ordinary_slots)
    }

    pub(crate) fn try_claim_slot(&self) -> Result<Option<OwnedSemaphorePermit>, PgError> {
        match self.ordinary_slots.clone().try_acquire_owned() {
            Ok(permit) => Ok(Some(permit)),
            Err(TryAcquireError::NoPermits) => Ok(None),
            Err(TryAcquireError::Closed) => Err(sqlx::Error::PoolClosed.into()),
        }
    }
    pub(crate) async fn acquire(&self) -> Result<ConnectionLease, sqlx::Error> {
        self.acquire_with(PoolAccess::Ordinary).await
    }
    async fn acquire_with(&self, access: PoolAccess<'_>) -> Result<ConnectionLease, sqlx::Error> {
        let start = self.timer.now();
        let permit = match access {
            PoolAccess::Ordinary => Some(self.ordinary_slot().await?),
            PoolAccess::Reserved(permit) if self.owns_slot(permit) => None,
            PoolAccess::Reserved(_) => {
                return Err(sqlx::Error::Protocol("wrong connection reservation".into()));
            }
            PoolAccess::Renewal => None,
        };
        let admitted = self.timer.now();
        // SQLx pool acquisition includes TLS connection setup. Keep that state out of each
        // caller's transaction, renewal and handler futures when they are composed together.
        let result = Box::pin(ConnectionLease::acquire(&self.pool, permit)).await;
        tracing::debug!(
            admission_wait_us = admitted.saturating_duration_since(start).as_micros() as u64,
            pool_acquire_us = self
                .timer
                .now()
                .saturating_duration_since(admitted)
                .as_micros() as u64,
            "PostgreSQL connection acquisition"
        );
        let lease = result?;
        #[cfg(feature = "integration")]
        let mut lease = lease;
        #[cfg(feature = "integration")]
        {
            lease.fault = self.fault.swap(0, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(lease)
    }

    pub(crate) async fn acquire_for_transaction(
        &self,
        access: PoolAccess<'_>,
        #[cfg(feature = "integration")] injection: Option<TransactionInjection>,
    ) -> Result<ConnectionLease, sqlx::Error> {
        #[cfg(feature = "integration")]
        let fault = if let Some(injection) = injection {
            injection.before_acquire.await;
            Some(injection.fault)
        } else {
            None
        };
        let lease = self.acquire_with(access).await?;
        #[cfg(feature = "integration")]
        let mut lease = lease;
        #[cfg(feature = "integration")]
        if let Some(fault) = fault {
            lease.fault = fault as u8;
        }
        Ok(lease)
    }

    // SECURITY DEFINER calls use the same quarantine lease but no fabricated tenant identity.
    pub(crate) async fn relay<T: Send, F>(
        &self,
        binding: ExecutionBinding,
        cutoff: Deadline,
        operation: F,
    ) -> Result<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut PgConnection) -> BoxFuture<'a, Result<T, PgError>> + Send,
    {
        self.validate_binding(binding)?;
        let mut lease = stage(
            &self.timer,
            cutoff,
            LocalTxDeadlineStage::Acquire,
            self.acquire(),
        )
        .await?;
        let mut transaction = stage(
            &self.timer,
            cutoff,
            LocalTxDeadlineStage::Begin,
            lease.begin(),
        )
        .await?;
        let result = within(&self.timer, cutoff, |_| async {
            let millis = cutoff
                .remaining(self.timer.now())
                .unwrap_or_default()
                .as_millis()
                .max(1);
            let millis = i32::try_from(millis).map_err(|_| PgError::InvalidOperationTimeout)?;
            sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                .bind(format!("{millis}ms"))
                .execute(transaction.connection())
                .await?;
            crate::fence::setup(transaction.connection(), &binding, true).await?;
            operation(transaction.connection()).await
        })
        .await
        .unwrap_or_else(|error| Err(error.into()));
        match result {
            Ok(value) => {
                stage(
                    &self.timer,
                    cutoff,
                    LocalTxDeadlineStage::Commit,
                    transaction.commit(),
                )
                .await?;
                Ok(value)
            }
            Err(error) => {
                stage(
                    &self.timer,
                    cutoff,
                    LocalTxDeadlineStage::Rollback,
                    transaction.rollback(),
                )
                .await?;
                Err(error)
            }
        }
    }
}

pub(crate) fn settled<T>(attempt: LocalTxAttempt<T, PgError>) -> Result<T, PgError> {
    attempt.fold(Ok, Err, Err, Err, Err, Err)
}
#[cfg(feature = "rss-runtime")]
impl rss_runtime::ManagedResource for PgRuntime {
    fn name(&self) -> &str {
        "postgres-transactional-messaging"
    }
    async fn shutdown(&self) -> Result<(), rss_runtime::ShutdownError> {
        PgRuntime::close(self).await;
        Ok(())
    }
}

/// Borrowed tenant transaction for trusted companion infrastructure, not application handlers.
///
/// The borrow cannot escape or yield a pool handle. Arbitrary SQL can still change transaction
/// state or tenant settings: this is a trusted extension point, not a SQL security sandbox.
///
/// ```compile_fail
/// use rss_transactional_messaging_postgres::{PgTransaction, PgError};
/// async fn escape(tx: &mut PgTransaction<'_>) -> Result<&'static mut sqlx::PgConnection, PgError> {
///     tx.with_connection(|connection| Box::pin(async move { Ok(connection) })).await
/// }
/// ```
pub struct PgTransaction<'tx> {
    pub(crate) connection: &'tx mut PgConnection,
    pub(crate) outbox_admission: crate::outbox_admission::Admission,
    scope_restored: bool,
    binding: ExecutionBinding,
    cutoff: Deadline,
    pub(crate) timer: &'tx SharedExecutionTimer,
    owner: &'tx PgRuntime,
}
impl PgTransaction<'_> {
    pub(crate) fn new<'a>(
        connection: &'a mut PgConnection,
        binding: ExecutionBinding,
        cutoff: Deadline,
        owner: &'a PgRuntime,
    ) -> PgTransaction<'a> {
        PgTransaction {
            connection,
            outbox_admission: crate::outbox_admission::Admission::Open,
            scope_restored: true,
            binding,
            cutoff,
            timer: &owner.timer,
            owner,
        }
    }
    pub(crate) fn check_scope(&self) -> Result<(), PgError> {
        if !self.scope_restored {
            return Err(PgError::invariant());
        }
        Ok(())
    }
    pub(crate) fn check_commit(&self) -> Result<(), PgError> {
        self.check_scope()?;
        self.outbox_admission.check_commit()
    }
    pub(crate) fn binding(&self) -> &ExecutionBinding {
        &self.binding
    }
    pub(crate) fn belongs_to(&self, owner: &PgRuntime) -> bool {
        std::ptr::eq(self.owner, owner)
    }
    pub(crate) async fn setup(&mut self) -> Result<(), PgError> {
        self.setup_context(true).await
    }
    async fn setup_context(&mut self, lock: bool) -> Result<(), PgError> {
        let millis = self
            .cutoff
            .remaining(self.timer.now())
            .unwrap_or_default()
            .as_millis()
            .max(1);
        let millis = i32::try_from(millis).map_err(|_| PgError::InvalidOperationTimeout)?;
        stage(
            self.timer,
            self.cutoff,
            LocalTxDeadlineStage::Setup,
            sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                .bind(format!("{millis}ms"))
                .execute(&mut *self.connection),
        )
        .await?;
        crate::fence::setup(self.connection, &self.binding, lock).await?;
        Ok(())
    }
    /// Tenant bound by the transaction owner.
    #[must_use]
    pub const fn tenant_id(&self) -> TenantId {
        self.binding.tenant()
    }
    /// Original expected epoch bound by the transaction owner.
    ///
    /// Companion SQL scope borrowing does not change this identity. This reads the
    /// admitted binding, never the database's current epoch, and does not re-admit work.
    #[must_use]
    pub const fn expected_epoch(&self) -> Epoch {
        self.binding.epoch()
    }
    /// Current remaining budget, never a fresh timeout.
    #[must_use]
    pub fn deadline(&self) -> OperationDeadline {
        OperationDeadline::from_cutoff(self.cutoff, self.timer)
    }
    /// Borrow a companion tenant's SQL scope while retaining this transaction's owner.
    ///
    /// The host supplies the exact companion execution identity on the same storage.
    /// Its execution fence is checked and held through the outer commit or rollback.
    /// On success the original tenant and execution context are restored; `tenant_id`,
    /// `expected_epoch`, and outbox ownership never change. This grants no product authorization.
    /// Errors or cancellation permanently prevent further SQL and commit on this view.
    pub async fn with_tenant_connection<T: Send, F>(
        &mut self,
        binding: ExecutionBinding,
        operation: F,
    ) -> Result<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut PgConnection) -> BoxFuture<'a, Result<T, sqlx::Error>> + Send,
    {
        self.check_scope()?;
        // ref: sqlx-core 0.9.0 transaction.rs: mark unfinished before awaiting I/O.
        self.scope_restored = false;
        self.owner.validate_binding(binding)?;
        within(self.timer, self.cutoff, |_| async {
            crate::fence::setup(self.connection, &binding, true).await?;
            let result = operation(self.connection).await?;
            crate::fence::setup(self.connection, &self.binding, false).await?;
            self.scope_restored = true;
            Ok(result)
        })
        .await?
    }
    /// Reborrow caller context together with the connection under this transaction's cutoff.
    /// Context may contain non-static references. Neither borrow nor lifecycle authority can
    /// escape the callback; errors still belong to the enclosing transaction owner.
    pub async fn with_connection_context<C: Send, T: Send, F>(
        &mut self,
        context: &mut C,
        operation: F,
    ) -> Result<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut C, &'a mut PgConnection) -> BoxFuture<'a, Result<T, sqlx::Error>>
            + Send,
    {
        self.check_scope()?;
        stage(
            self.timer,
            self.cutoff,
            LocalTxDeadlineStage::Operation,
            operation(context, self.connection),
        )
        .await
    }
    /// Borrow the connection for a bounded SQL operation. No lifecycle authority is transferred.
    pub async fn with_connection<T: Send, F>(&mut self, operation: F) -> Result<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut PgConnection) -> BoxFuture<'a, Result<T, sqlx::Error>> + Send,
    {
        self.check_scope()?;
        stage(
            self.timer,
            self.cutoff,
            LocalTxDeadlineStage::Operation,
            operation(self.connection),
        )
        .await
    }
}

// ref: baseline/pre-community-core-20260902:adapters/postgres/src/cotx/settlement.rs
// ref: launchbadge/sqlx sqlx-core/src/transaction.rs@v0.8.6
#[cfg(feature = "integration")]
pub(crate) struct TransactionInjection {
    pub(crate) fault: PgTransactionFault,
    pub(crate) before_acquire: BoxFuture<'static, ()>,
}

pub(crate) enum PoolAccess<'a> {
    Ordinary,
    Reserved(&'a OwnedSemaphorePermit),
    Renewal,
}

pub(crate) struct ConnectionLease {
    connection: PoolConnection<Postgres>,
    _ordinary_slot: Option<OwnedSemaphorePermit>,
    quarantine: bool,
    #[cfg(feature = "integration")]
    fault: u8,
}
impl ConnectionLease {
    pub(crate) async fn acquire(
        pool: &PgPool,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            connection: pool.acquire().await?,
            _ordinary_slot: permit,
            quarantine: true,
            #[cfg(feature = "integration")]
            fault: 0,
        })
    }
    pub(crate) async fn begin(&mut self) -> Result<BorrowedTransaction<'_>, sqlx::Error> {
        let transaction = (*self.connection).begin().await?;
        Ok(BorrowedTransaction {
            transaction,
            quarantine: &mut self.quarantine,
            #[cfg(feature = "integration")]
            fault: self.fault,
        })
    }
}
impl Drop for ConnectionLease {
    fn drop(&mut self) {
        if self.quarantine {
            self.connection.close_on_drop();
        }
    }
}
pub(crate) struct BorrowedTransaction<'a> {
    transaction: Transaction<'a, Postgres>,
    quarantine: &'a mut bool,
    #[cfg(feature = "integration")]
    fault: u8,
}
impl BorrowedTransaction<'_> {
    pub(crate) fn connection(&mut self) -> &mut PgConnection {
        &mut self.transaction
    }
    pub(crate) async fn commit(self) -> Result<(), sqlx::Error> {
        #[cfg(feature = "integration")]
        if self.fault == PgTransactionFault::CommitPending as u8 {
            std::future::pending::<()>().await;
        }
        self.transaction.commit().await?;
        #[cfg(feature = "integration")]
        if self.fault == PgTransactionFault::CommitAcknowledgedPending as u8 {
            std::future::pending::<()>().await;
        }
        #[cfg(feature = "integration")]
        if self.fault == PgTransactionFault::CommitUnknownAfterAck as u8 {
            return Err(sqlx::Error::PoolTimedOut);
        }
        *self.quarantine = false;
        Ok(())
    }
    pub(crate) async fn rollback(self) -> Result<(), sqlx::Error> {
        self.transaction.rollback().await?;
        #[cfg(feature = "integration")]
        if self.fault == PgTransactionFault::RollbackFailedAfterAck as u8 {
            return Err(sqlx::Error::PoolTimedOut);
        }
        *self.quarantine = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "recovery")]
    #[tokio::test]
    async fn archive_probe_preserves_execution_failure() -> Result<(), Box<dyn std::error::Error>> {
        struct Frozen;
        impl Clock for Frozen {
            fn now(&self) -> std::time::Instant {
                {
                    #[allow(
                        clippy::disallowed_methods,
                        reason = "the fixed injected test clock owns its epoch"
                    )]
                    fn epoch() -> std::time::Instant {
                        std::time::Instant::now()
                    }
                    static ORIGIN: std::sync::OnceLock<std::time::Instant> =
                        std::sync::OnceLock::new();
                    *ORIGIN.get_or_init(epoch)
                }
            }
        }
        impl ExecutionTimer for Frozen {
            async fn sleep_until(&self, _: Deadline) {
                std::future::pending::<()>().await
            }
        }
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
        pool.close().await;
        let runtime = PgRuntime {
            ordinary_slots: Arc::new(Semaphore::new(1)),
            storage: StorageIdentity::new([1; 16], [2; 16])?,
            pool,
            timer: SharedExecutionTimer::new(Frozen),
            #[cfg(feature = "recovery")]
            projection_slots: tokio::sync::Semaphore::new(1),
            #[cfg(feature = "integration")]
            fault: std::sync::atomic::AtomicU8::new(0),
        };
        let deadline = OperationDeadline::from_cutoff(
            Deadline::from_timeout(&runtime.timer, std::time::Duration::ZERO)?,
            &runtime.timer,
        );
        let result = crate::archive::check(&runtime, deadline).await;
        assert!(
            matches!(
                result,
                Err(PgError::Operation {
                    kind: MessagingErrorKind::DeadlineElapsed,
                    ..
                })
            ),
            "{result:?}"
        );
        let deadline = OperationDeadline::from_cutoff(
            Deadline::from_timeout(&runtime.timer, std::time::Duration::from_secs(1))?,
            &runtime.timer,
        );
        let result = crate::archive::check(&runtime, deadline).await;
        assert!(
            matches!(
                result,
                Err(PgError::Operation {
                    kind: MessagingErrorKind::Permanent,
                    ..
                })
            ),
            "{result:?}"
        );
        Ok(())
    }
    #[test]
    fn probe_preserves_transient_failures() {
        for source in [
            sqlx::Error::PoolTimedOut,
            sqlx::Error::Io(std::io::Error::other("secret endpoint")),
        ] {
            let error = PgError::probe(source);
            assert_eq!(error.kind(), MessagingErrorKind::Transient);
            assert!(!format!("{error:?}").contains("secret endpoint"));
        }
        assert!(matches!(
            PgError::probe(sqlx::Error::ColumnNotFound("missing".into())),
            PgError::StorageContractProbe(_)
        ));
    }
    #[test]
    fn closed_pool_is_not_retryable() {
        assert_eq!(
            PgError::from(sqlx::Error::PoolClosed).kind(),
            MessagingErrorKind::Permanent
        );
        assert_eq!(
            PgError::probe(sqlx::Error::PoolClosed).kind(),
            MessagingErrorKind::Permanent
        );
    }
    #[test]
    fn sql_errors_have_closed_safe_classifications() {
        for (code, expected) in [
            ("23505", MessagingErrorKind::Conflict),
            ("23514", MessagingErrorKind::Permanent),
            ("40001", MessagingErrorKind::Transient),
            ("08006", MessagingErrorKind::Transient),
            ("42501", MessagingErrorKind::Permanent),
            ("42P01", MessagingErrorKind::Invariant),
            ("22003", MessagingErrorKind::Permanent),
            ("28P01", MessagingErrorKind::Permanent),
            ("3D000", MessagingErrorKind::Permanent),
        ] {
            assert_eq!(sqlstate_kind(Some(code)), expected);
        }
        assert_eq!(sqlstate_kind(None), MessagingErrorKind::Invariant);
        assert_eq!(
            PgError::from(sqlx::Error::PoolTimedOut).kind(),
            MessagingErrorKind::Transient
        );
        let error = PgError::from(sqlx::Error::ColumnNotFound("secret-column".into()));
        assert_eq!(error.kind(), MessagingErrorKind::Invariant);
        assert!(!format!("{error:?}").contains("secret-column"));
    }
}
