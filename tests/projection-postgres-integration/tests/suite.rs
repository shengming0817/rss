/* rss-ci
[[risk_group]]
id = "projection-postgres.consumer"
owner_package = "rss-projection-postgres"
owns_containers = true
inputs = ["src/execution/batch.rs", "src/journal_page.sql"]
test_inputs = ["tests/examples/"]
*/
mod examples;
use rss_projection_postgres::MIGRATION_SQL;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
