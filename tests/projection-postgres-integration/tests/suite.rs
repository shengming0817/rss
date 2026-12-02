mod examples;
use rss_projection_postgres::MIGRATION_SQL;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
