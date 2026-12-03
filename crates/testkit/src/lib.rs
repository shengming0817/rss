//! Internal provider fixtures and bounded waits for component integration tests.
//!
//! The Make launcher owns shared brokers across test processes. Exclusive scenarios retain
//! their own guards; private descriptors carry explicit connection material for shared clients.
//! Transactional messaging conformance belongs to `rss-transactional-messaging-testkit`.

#![forbid(unsafe_code)]

mod wait;
pub use wait::{await_delay, await_try};

#[cfg(feature = "containers")]
mod containers;
#[cfg(feature = "containers")]
pub use containers::{
    BridgeNetwork, ClickHouseFixture, DedicatedPg, FixtureError, KafkaTlsFixture,
    KafkaTlsServerIdentity, KeycloakFixture, MqttTlsFixture, NetworkAttachment, PgConnParams,
    PgTlsFixture, PgTlsServerIdentity, RabbitFixture, RabbitTlsFixture, RedisFixture,
    S3ArchiveFixture, S3ArchiveServer, bridge_network, clickhouse_tls, dedicated_postgres_tls,
    exclusive_kafka_tls, exclusive_mqtt_tls, exclusive_rabbitmq, keycloak_tls, launch,
    managed_redis, postgres_tls, rabbitmq_tls, shared_kafka_tls, shared_mqtt_tls, shared_rabbitmq,
    timescaledb_tls,
};

/// A bounded readiness probe exhausted its total deadline.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TestkitError {
    /// Wrap with context naming the expected ready condition.
    #[error(
        "wait timed out after {waited_ms}ms (wrap with context naming the expected ready condition)"
    )]
    WaitTimeout { waited_ms: u64 },
}

#[cfg(feature = "containers")]
pub mod example_process;

#[cfg(feature = "containers")]
pub mod rss_probe;
