/// Closed, redacted admission failure category; contains no database identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionViolation {
    /// Schema revision, relation identity or durability differs.
    Schema,
    /// Runtime or definer role violates the contract.
    Role,
    /// Object access or delegation privileges violate the contract.
    Permissions,
    /// Row-level isolation differs.
    Rls,
    /// Function signature, body or execution configuration differs.
    Functions,
    /// Column shape differs.
    Columns,
    /// Validated constraints differ.
    Constraints,
}
use rss_redact::RedactedSource;
/// Ledger operation error. Transaction settlement is represented separately by canonical `LocalTxAttempt`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Live admission contract violation, without provider or tenant data.
    #[error("ledger admission violation: {0:?}")]
    Admission(AdmissionViolation),
    /// Original operation failure and the reason rollback could not be confirmed.
    /// Use the enclosing `LocalTxAttempt` to determine settlement: `CommitUnknown`
    /// if cancellation or expiry prevented starting rollback, or `RollbackFailed`
    /// if rollback was attempted and its acknowledgement could not be established.
    #[error("ledger rollback unconfirmed")]
    Rollback {
        /// Failure triggering rollback.
        operation: Box<Error>,
        /// Cause that prevented starting rollback or confirming its acknowledgement.
        settlement: Box<Error>,
    },
    /// Protocol rejection.
    #[error(transparent)]
    Protocol(#[from] rss_ledger::Error),
    /// Stable record identity was reused with different bytes.
    #[error("ledger record identity conflict")]
    Conflict,
    /// Live schema or role contract is unsafe or stored state is inconsistent.
    #[error("incompatible ledger storage contract")]
    StorageContract,
    /// The complete window and predecessor exceed the caller's encoded byte budget.
    /// No partial window is returned and payload authentication has not been performed.
    #[error("ledger read byte budget exceeded")]
    ReadBudgetExceeded,
    /// The caller rejected its business operation.
    #[error("ledger transaction operation rejected")]
    Rejected,
    /// Remaining operation budget elapsed.
    #[error("ledger deadline elapsed")]
    Deadline(rss_transactional_messaging::transaction::LocalTxDeadlineStage),
    /// Caller or PostgreSQL statement cancellation was observed.
    #[error("ledger operation cancelled")]
    Cancelled(rss_transactional_messaging::transaction::LocalTxDeadlineStage),
    /// Original message owner's classification, without losing settlement semantics.
    #[cfg(feature = "messaging")]
    #[error(transparent)]
    Messaging(#[from] rss_transactional_messaging_postgres::PgError),
    /// Redacted database failure; classification alone does not authorize retry.
    #[error("ledger storage unavailable")]
    Storage(#[source] RedactedSource),
}
/// Decode a Ledger definer protocol rejection when its SQL call is composed by another adapter.
pub fn protocol_error(code: &str) -> Option<rss_ledger::Error> {
    match code {
        "PL001" => Some(rss_ledger::Error::ScopeMismatch),
        "PL002" => Some(rss_ledger::Error::UnsupportedKey),
        "PL003" => Some(rss_ledger::Error::UnsupportedEncoding),
        "PL004" => Some(rss_ledger::Error::SequenceExhausted),
        "PL005" => Some(rss_ledger::Error::SequenceGap),
        _ => None,
    }
}
pub(crate) fn sql_error(e: sqlx::Error) -> Error {
    let code = e.as_database_error().and_then(|e| e.code());
    if let Some(reason) = code.as_deref().and_then(protocol_error) {
        return reason.into();
    }
    match code.as_deref() {
        Some("57014") => Error::Cancelled(
            rss_transactional_messaging::transaction::LocalTxDeadlineStage::Operation,
        ),
        Some("23505") => Error::StorageContract,
        Some("42501" | "42P01" | "42883" | "23514" | "23503") => Error::StorageContract,
        _ => Error::Storage(RedactedSource::new(e)),
    }
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        if error.as_database_error().and_then(|e| e.code()).as_deref() == Some("57014") {
            Self::Cancelled(
                rss_transactional_messaging::transaction::LocalTxDeadlineStage::Operation,
            )
        } else {
            Self::Storage(RedactedSource::new(error))
        }
    }
}
