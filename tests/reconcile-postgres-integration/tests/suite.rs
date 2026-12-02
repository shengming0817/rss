/* rss-ci
[[risk_group]]
id = "reconcile-postgres.consumer"
owner_package = "rss-reconcile-postgres"
*/
mod examples;
use rss_reconcile_postgres::MIGRATION_SQL;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
