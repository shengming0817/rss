/* rss-ci
[[risk_group]]
id = "timeseries-postgres.consumer"
owner_package = "rss-timeseries-postgres"
*/
mod examples;
use std::time::Duration;
#[path = "../../fixtures/timeseries_roles.rs"]
mod roles;
use roles::{ROLES, TENANT};
const GRANTS: &str = "GRANT USAGE ON SCHEMA rss_timeseries TO ts_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_timeseries TO ts_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_timeseries TO ts_runtime; REVOKE EXECUTE ON FUNCTION rss_timeseries.create_partition(bigint,bigint) FROM ts_runtime;";
