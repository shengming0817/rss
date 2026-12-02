/* rss-ci
[[risk_group]]
id = "projection-postgres.consumer"
owner_package = "rss-projection-postgres"
owns_containers = true
*/
mod examples;
use rss_projection_postgres::MIGRATION_SQL;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
