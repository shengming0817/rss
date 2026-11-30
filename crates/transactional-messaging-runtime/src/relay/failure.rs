//! Original operation, canonical certainty and provider-owned read-only recovery evidence.
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    outbox::{OutboxDisposition, OutboxFailure},
    transaction::LocalTxFailure,
};

/// The original operation; settlement retains its requested terminal intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayOperation {
    /// Local admission or scheduling, before a provider call.
    Admission,
    /// Acquiring a bounded batch.
    Claim,
    /// Checking or renewing one original lease, before publication.
    Lease,
    /// Recording the supplied publication disposition.
    Settlement(OutboxDisposition),
}

/// Failure certainty, independent from its operation and diagnostic cause.
#[derive(Debug, thiserror::Error)]
pub enum RelayFailureKind {
    /// The runtime did not invoke the provider, or lease preparation failed.
    #[error("relay preparation failed: {0}")]
    Preparation(OutboxFailure),
    /// The provider acknowledged commit, but its returned claims violated the request bound.
    /// No returned claim was executed; evidence is limited to the admitted request size.
    #[error("committed relay response rejected: {0}")]
    RejectedCommitted(OutboxFailure),
    /// Provider-reported canonical transaction outcome.
    #[error("relay transaction failed: {0}")]
    Transaction(LocalTxFailure<OutboxFailure>),
    /// The provider was invoked but its terminal result was not observed.
    #[error("relay result unobserved: {0}")]
    Unobserved(OutboxFailure),
}
impl RelayFailureKind {
    fn evidence(&self) -> &OutboxFailure {
        match self {
            Self::Preparation(e) | Self::RejectedCommitted(e) | Self::Unobserved(e) => e,
            Self::Transaction(e) => e.error(),
        }
    }
    fn retryable(&self) -> bool {
        let transient = |kind| {
            matches!(
                kind,
                MessagingErrorKind::Transient | MessagingErrorKind::DeadlineElapsed
            )
        };
        match self {
            Self::Preparation(e) => transient(e.kind()),
            Self::Transaction(e) => e.as_attempt().fold(
                |_| false,
                |e| transient(e.kind()),
                |e| transient(e.kind()),
                |_| false,
                |_| false,
                |_| false,
            ),
            Self::Unobserved(_) | Self::RejectedCommitted(_) => false,
        }
    }
}

/// One original operation and its failure. Recovery evidence grants no execution authority.
#[derive(thiserror::Error)]
#[error("relay {operation:?}: {outcome}")]
pub struct RelayFailure<R> {
    operation: RelayOperation,
    #[source]
    outcome: RelayFailureKind,
    recovery: Option<R>,
}
impl<R> std::fmt::Debug for RelayFailure<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayFailure")
            .field("operation", &self.operation)
            .field("outcome", &self.outcome)
            .field("has_recovery", &self.recovery.is_some())
            .finish()
    }
}
impl<R> RelayFailure<R> {
    pub(super) fn new(
        operation: RelayOperation,
        outcome: RelayFailureKind,
        recovery: Option<R>,
    ) -> Self {
        Self {
            operation,
            outcome,
            recovery,
        }
    }
    /// Diagnostic cause alone never grants retry authority.
    pub fn kind(&self) -> MessagingErrorKind {
        self.outcome.evidence().kind()
    }
    /// Original operation and, for settlement, requested disposition.
    pub fn operation(&self) -> RelayOperation {
        self.operation
    }
    /// Inspect the canonical result before deciding recovery.
    pub fn outcome(&self) -> &RelayFailureKind {
        &self.outcome
    }
    /// Original message coordinates available for this failed operation.
    pub fn evidence(&self) -> &OutboxFailure {
        self.outcome.evidence()
    }
    /// Provider-owned read-only coordinate captured before settlement consumed the claim.
    pub fn recovery(&self) -> Option<&R> {
        self.recovery.as_ref()
    }
    /// Retain all operation and recovery information when consuming the failure.
    pub fn into_parts(self) -> (RelayOperation, RelayFailureKind, Option<R>) {
        (self.operation, self.outcome, self.recovery)
    }
    pub(super) fn retryable(&self) -> bool {
        self.outcome.retryable()
    }
}
impl<R> From<MessagingError> for RelayFailure<R> {
    fn from(error: MessagingError) -> Self {
        Self::new(
            RelayOperation::Admission,
            RelayFailureKind::Preparation(OutboxFailure::new(error, vec![])),
            None,
        )
    }
}

/// Every failed operation of a bounded batch or shutdown drain.
#[derive(thiserror::Error)]
#[error("relay failed in {} operations", .failures.len())]
pub struct RelayFailures<R> {
    failures: Vec<RelayFailure<R>>,
}
impl<R> std::fmt::Debug for RelayFailures<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayFailures")
            .field("failures", &self.failures)
            .finish()
    }
}
impl<R> RelayFailures<R> {
    pub(super) fn new(failures: Vec<RelayFailure<R>>) -> Self {
        Self { failures }
    }
    /// Inspect every failure; the first error is not a batch verdict.
    pub fn failures(&self) -> &[RelayFailure<R>] {
        &self.failures
    }
    /// Take every failure with its original operation and recovery evidence.
    pub fn into_failures(self) -> Vec<RelayFailure<R>> {
        self.failures
    }
}
impl<R> From<RelayFailure<R>> for RelayFailures<R> {
    fn from(error: RelayFailure<R>) -> Self {
        Self::new(vec![error])
    }
}
impl<R> From<MessagingError> for RelayFailures<R> {
    fn from(error: MessagingError) -> Self {
        RelayFailure::from(error).into()
    }
}
