//! Narrow archive pool. Neither raw SQL nor the underlying runtime escapes this capability.
use rss_request_context::ExecutionTimer;
mod repository;
use crate::{PgConfig, PgError, PgRuntime};
use rss_transactional_messaging::{policy::OperationDeadline, transaction::LocalTxAttempt};
use rss_transactional_messaging_recovery::archive::Error;
/// PostgreSQL archive capability with private transaction authority.
pub struct PgArchiveRepository {
    runtime: PgRuntime,
    retired_scan_limit: u16,
}
impl PgArchiveRepository {
    /// Validate the archive schema on its dedicated pool.
    pub async fn connect<C: ExecutionTimer + 'static>(
        config: PgConfig,
        timer: C,
        storage: rss_transactional_messaging::fence::StorageIdentity,
    ) -> Result<Self, Error> {
        Ok(Self {
            retired_scan_limit: 64,
            runtime: PgRuntime::connect_profile(
                config,
                timer,
                storage,
                crate::transaction::Profile::Archive,
            )
            .await
            .map_err(error)?,
        })
    }
    /// Bound expired generations inspected per claim (1..=1024, default 64).
    /// This runtime budget is independent of immutable archive request identity.
    pub fn with_retired_scan_limit(mut self, limit: u16) -> Result<Self, Error> {
        if !(1..=1024).contains(&limit) {
            return Err(Error::Invalid);
        }
        self.retired_scan_limit = limit;
        Ok(self)
    }
    /// Close the privately owned pool.
    pub async fn close(&self) {
        self.runtime.close().await;
    }
    /// Inject one transaction fault for real-provider recovery verification.
    #[cfg(feature = "integration")]
    pub fn inject_next_transaction_fault(&self, fault: crate::PgTransactionFault) {
        self.runtime.inject_next_transaction_fault(fault);
    }
}
fn error(e: PgError) -> Error {
    match e {
        PgError::Archive(value) => return value,
        PgError::IncompatibleStorageContract(_) | PgError::StorageContractProbe(_) => {
            return Error::StorageContract;
        }
        PgError::PermissionDenied(_) => return Error::PermissionDenied,
        _ => {}
    }
    match e.kind() {
        rss_transactional_messaging::error::MessagingErrorKind::Conflict
        | rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost => Error::Conflict,
        rss_transactional_messaging::error::MessagingErrorKind::DeadlineElapsed => Error::Deadline,
        rss_transactional_messaging::error::MessagingErrorKind::Invariant => Error::Evidence,
        rss_transactional_messaging::error::MessagingErrorKind::Permanent => Error::Permanent,
        rss_transactional_messaging::error::MessagingErrorKind::Transient => Error::Unavailable,
    }
}
fn attempt<T>(v: LocalTxAttempt<T, PgError>) -> LocalTxAttempt<T, Error> {
    v.fold(
        LocalTxAttempt::committed,
        |e| LocalTxAttempt::not_started(error(e)),
        |e| LocalTxAttempt::rolled_back(error(e)),
        |e| LocalTxAttempt::rollback_failed(error(e)),
        |e| LocalTxAttempt::commit_unknown(error(e)),
        |e| LocalTxAttempt::fenced(error(e)),
    )
}
pub(crate) async fn check(runtime: &PgRuntime, deadline: OperationDeadline) -> Result<(), PgError> {
    let cutoff = rss_request_context::Deadline::from_timeout(&runtime.timer, deadline.timeout())
        .map_err(|_| PgError::invariant())?;
    let valid = rss_transactional_messaging::policy::within(&runtime.timer, cutoff, |_| async {
        sqlx::query_scalar::<_, bool>(include_str!("probe.sql"))
            .fetch_one(&runtime.pool)
            .await
    })
    .await?
    .map_err(PgError::probe)?;
    if valid {
        Ok(())
    } else {
        Err(PgError::Archive(Error::StorageContract))
    }
}

fn sql_error(error: sqlx::Error) -> PgError {
    if matches!(&error,sqlx::Error::Database(db) if db.code().as_deref()==Some("PZ001")) {
        return PgError::classified(
            rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost,
            Error::Conflict,
        );
    }
    let kind = match &error {
        sqlx::Error::Database(db) => match db.code().as_deref() {
            Some("PZ002") => Some(Error::Missing),
            Some("PZ003") => Some(Error::Evidence),
            Some("P0002") => Some(Error::NotFound),
            Some("22023") => Some(Error::Retention),
            Some("40001") => Some(Error::Conflict),
            Some("55P03") => Some(Error::Busy),
            Some("23514") => Some(Error::Evidence),
            Some("42P01" | "42703" | "42883") => Some(Error::StorageContract),
            _ => None,
        },
        _ => None,
    };
    match kind {
        Some(kind) => PgError::Archive(kind),
        None => error.into(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn permanent_failures_are_not_unavailable() {
        use super::*;
        use rss_transactional_messaging::error::MessagingErrorKind as Kind;
        let mapped = error(PgError::classified(
            Kind::Permanent,
            std::io::Error::other("secret"),
        ));
        assert_eq!(mapped, Error::Permanent);
    }
    #[test]
    fn archive_size_projections_match_core() {
        let limit = rss_transactional_messaging_recovery::archive::MAX_OBJECT_BYTES;
        assert!(
            crate::MIGRATION_SQL.contains(&format!("octet_length(prepared) BETWEEN 1 AND {limit}"))
        );
        assert!(include_str!("probe.sql").contains(&format!("octet_length(prepared) <= {limit}")));
    }
}
