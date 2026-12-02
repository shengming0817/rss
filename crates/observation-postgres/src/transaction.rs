// ref: launchbadge/sqlx sqlx-core/src/transaction.rs@v0.9.0
// ref: baseline 5b63e10 adapters/postgres/src/cotx/settlement.rs
use rss_observation::{Error, ErrorKind};
use sqlx::{Postgres, pool::PoolConnection};
pub(crate) struct Lease {
    pub connection: PoolConnection<Postgres>,
    pub settled: bool,
}
impl Drop for Lease {
    fn drop(&mut self) {
        if !self.settled {
            self.connection.close_on_drop();
        }
    }
}
pub(crate) fn sql_error(error: sqlx::Error) -> Error {
    let kind = match error.as_database_error().and_then(|e| e.code()).as_deref() {
        // Server cancellation is an operation failure. The transaction owner must acknowledge
        // rollback before exposing Deadline; commit/rollback errors have separate classifiers.
        Some("57014" | "55P03") => ErrorKind::Deadline,
        Some("23505" | "OB001") => ErrorKind::Conflict,
        Some("OB005") => ErrorKind::InvalidInput,
        Some("OB006") => ErrorKind::UnknownStream,
        Some("OB007" | "42501") => ErrorKind::Unauthorized,
        Some("OB002") => ErrorKind::StaleEpoch,
        Some("OB003") => ErrorKind::LifecycleConflict,
        Some("OB004" | "23514" | "23503" | "42P01" | "42703") => ErrorKind::Invariant,
        _ => {
            if matches!(error, sqlx::Error::PoolClosed) {
                ErrorKind::Closed
            } else {
                ErrorKind::Storage
            }
        }
    };
    Error::provider(kind, error)
}



use rss_observation::Clock;
use rss_request_context::Deadline;
use std::{
    future::Future,
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};
/// Private settlement progress survives cancellation of the inner future.
pub(crate) struct Progress(AtomicU8);
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum Stage {
    Waiting = 0,
    Effects = 1,
    Rollback = 2,
}
impl Progress {
    pub fn new() -> Self {
        Self(AtomicU8::new(Stage::Waiting as u8))
    }
    pub fn set(&self, stage: Stage) {
        self.0.store(stage as u8, Ordering::SeqCst);
    }
    pub(crate) fn timed_out(&self) -> ErrorKind {
        match self.0.load(Ordering::SeqCst) {
            0 => ErrorKind::Deadline,
            1 => ErrorKind::CommitUnknown,
            2 => ErrorKind::RollbackFailed,
            _ => ErrorKind::Invariant,
        }
    }
}
pub(crate) async fn within<C: Clock, T>(
    clock: &C,
    deadline: Deadline,
    progress: &Progress,
    future: impl Future<Output = T>,
) -> Result<T, Error> {
    let remaining = deadline.remaining(clock.now()).ok_or(ErrorKind::Deadline)?;
    tokio::time::timeout(remaining, future)
        .await
        .map_err(|_| Error::new(progress.timed_out()))
}
/// Validate runtime budgets before acquisition; startup probes retain their own admission policy.
pub(crate) fn runtime_budget(remaining: Duration) -> Result<Duration, Error> {
    if remaining.is_zero() {
        return Err(ErrorKind::Deadline.into());
    }
    if remaining.as_nanos().div_ceil(1_000_000) > i32::MAX as u128 {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(remaining)
}
pub(crate) fn watchdog(remaining: Duration) -> String {
    format!("{}ms", remaining.as_millis().clamp(1, i32::MAX as u128))
}



#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_budgets_are_checked_without_clamping() {
        assert_eq!(
            runtime_budget(Duration::ZERO).err().map(|e| e.kind()),
            Some(ErrorKind::Deadline)
        );
        for value in [
            Duration::from_nanos(1),
            Duration::from_secs(60),
            Duration::from_millis(i32::MAX as u64),
        ] {
            assert_eq!(runtime_budget(value).ok(), Some(value));
        }
        for value in [
            Duration::MAX,
            Duration::from_millis(i32::MAX as u64) + Duration::from_nanos(1),
        ] {
            assert_eq!(
                runtime_budget(value).err().map(|e| e.kind()),
                Some(ErrorKind::InvalidInput)
            );
        }
    }
    #[test]
    fn postgres_watchdog_bounds() {
        assert_eq!(watchdog(Duration::ZERO), "1ms");
        assert_eq!(watchdog(Duration::from_millis(42)), "42ms");
        assert_eq!(
            watchdog(Duration::from_millis(i32::MAX as u64)),
            "2147483647ms"
        );
        assert_eq!(watchdog(Duration::MAX), "2147483647ms");
    }
}
