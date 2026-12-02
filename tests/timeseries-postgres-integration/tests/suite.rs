/* rss-ci
[[risk_group]]
id = "timeseries-postgres.consumer"
owner_package = "rss-timeseries-postgres"
*/
mod examples;
use std::time::Duration;
#[path = "../../fixtures/timeseries_roles.rs"]
mod roles;
use roles::{GRANTS, ROLES, TENANT};
