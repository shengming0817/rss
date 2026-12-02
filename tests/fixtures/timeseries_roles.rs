pub const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
pub const ROLES: &str = "CREATE ROLE ts_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE ts_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE ts_migrator LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; GRANT ts_owner TO ts_migrator; GRANT CREATE ON DATABASE rss_test TO ts_owner;";
pub const GRANTS: &str = include_str!("timeseries_grants.sql");
