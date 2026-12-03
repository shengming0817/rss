/* rss-ci
[[risk_group]]
id = "saga-postgres.consumer"
owner_package = "rss-saga-postgres"
test_inputs = ["tests/examples/"]
owns_containers = true
*/
mod examples;
pub mod pg;
