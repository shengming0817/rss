#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
mod execution;
mod journal;
mod probe;
mod transaction;
pub use execution::{PgCheckpoint, PgClaim, PgEffect, PgEffectOutcome, PgProjection};
pub use journal::append_in_transaction;

pub use transaction::{CloseOutcome, EffectIsolation, PgOperationError, PgStore, PgTransaction};
/// Fresh component schema for a dedicated external migrator. Executes nothing.
pub const MIGRATION_SQL: &str = include_str!("../migrations/install.sql");
