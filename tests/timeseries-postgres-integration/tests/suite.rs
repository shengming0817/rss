/* rss-ci
[[risk_group]]
id = "timeseries-postgres.consumer"
owner_package = "rss-timeseries-postgres"
owns_containers = true
*/
mod examples;
use std::time::Duration;
const TENANT: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const ROLES: &str = "CREATE ROLE ts_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE ts_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE ts_migrator LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; GRANT ts_owner TO ts_migrator; GRANT CREATE ON DATABASE rss_test TO ts_owner;";
const GRANTS: &str = "GRANT USAGE ON SCHEMA rss_timeseries TO ts_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_timeseries TO ts_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_timeseries TO ts_runtime; REVOKE EXECUTE ON FUNCTION rss_timeseries.create_partition(bigint,bigint) FROM ts_runtime;";
