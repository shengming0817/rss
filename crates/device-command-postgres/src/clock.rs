//! Command time only; transaction, messaging and authorization clocks remain independent.
use rss_transactional_messaging_postgres::{PgError, PgTransaction};

/// Explicit authoritative time source for command decisions, in Unix microseconds.
pub enum CommandClock {
    /// Read PostgreSQL time inside the admitted transaction.
    Postgres,
}
impl CommandClock {
    pub(crate) async fn now(&self, tx: &mut PgTransaction<'_>) -> Result<i64, PgError> {
        match self {
            Self::Postgres => crate::persistence::now(tx).await,
        }
    }
}



