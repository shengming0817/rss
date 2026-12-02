#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
mod clock;
mod persistence;
mod probe;
mod store;
mod supersede;
pub use clock::CommandClock;

pub use store::PgStore;

/// Fresh component schema, executed only by an external migration owner.
pub const MIGRATION_SQL: &str = include_str!("../migrations/0001_create_device_command.sql");
