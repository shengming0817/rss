/* rss-ci
[[risk_group]]
id = "reconcile-postgres.consumer"
owner_package = "rss-reconcile-postgres"
owns_containers = true
*/
mod examples;
use rss_reconcile_postgres::MIGRATION_SQL;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
