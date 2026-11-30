//! Recovery retains canonical transaction certainty separately from failure cause.
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    outbox::OutboxFailure,
    transaction::LocalTxFailure,
};

/// One failed relay operation. An outer interruption is not a provider transaction result.
#[derive(Debug, thiserror::Error)]
pub enum RelayFailure {
    /// Failure outside the claim or settlement transaction.
    #[error("relay preparation failed: {0}")]
    Preparation(OutboxFailure),
    /// Provider-reported canonical outcome and original message evidence.
    #[error("relay transaction failed: {0}")]
    Transaction(#[from] LocalTxFailure<OutboxFailure>),
    /// The provider future ended before its outcome was observed.
    #[error("relay result unobserved: {0}")]
    Unobserved(OutboxFailure),
}
impl From<MessagingError> for RelayFailure {
    fn from(error: MessagingError) -> Self {
        Self::Preparation(OutboxFailure::new(error, vec![]))
    }
}
impl RelayFailure {
    /// Diagnostic category alone never grants retry authority.
    pub fn kind(&self) -> MessagingErrorKind {
        match self {
            Self::Preparation(e) => e.kind(),
            Self::Transaction(e) => e.error().kind(),
            Self::Unobserved(e) => e.kind(),
        }
    }
    pub(super) fn retryable(&self) -> bool {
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
            Self::Unobserved(_) => false,
        }
    }
}

/// Every failed member of a bounded batch or shutdown drain, in observation order.
#[derive(Debug, thiserror::Error)]
#[error("relay failed in {} operations", .failures.len())]
pub struct RelayFailures {
    failures: Vec<RelayFailure>,
}
impl RelayFailures {
    pub(super) fn new(failures: Vec<RelayFailure>) -> Self {
        Self { failures }
    }
    /// Inspect every outcome before choosing recovery; the first error is not a batch verdict.
    pub fn failures(&self) -> &[RelayFailure] {
        &self.failures
    }
    /// Take every failure and its original evidence.
    pub fn into_failures(self) -> Vec<RelayFailure> {
        self.failures
    }
}
impl From<RelayFailure> for RelayFailures {
    fn from(error: RelayFailure) -> Self {
        Self::new(vec![error])
    }
}
impl From<MessagingError> for RelayFailures {
    fn from(error: MessagingError) -> Self {
        RelayFailure::from(error).into()
    }
}
