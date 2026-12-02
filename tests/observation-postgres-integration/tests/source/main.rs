/* rss-ci
[[risk_group]]
id = "observation-postgres.source-page"
owner_package = "rss-observation-postgres"
namespace = "pages::ordered"
no_default_features = true
features = ["source"]
owns_containers = true
test_inputs = ["tests/source/pages.rs"]
inputs = ["src/projection.rs","src/projection/page.sql"]
[[risk_group]]
id = "observation-postgres.source-floor"
owner_package = "rss-observation-postgres"
namespace = "pages::released"
no_default_features = true
features = ["source"]
owns_containers = true
test_inputs = ["tests/source/pages.rs"]
inputs = ["src/maintenance.rs","src/projection.rs","src/projection/page.sql"]
*/
#[path = "../../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../support/mod.rs"]
pub mod support;
use support::*;
use rss_observation::*;
use rss_observation_postgres::PgStore;
use std::time::Duration;
#[path = "../support/source.rs"]
pub mod source_support;
use source_support::*;
use std::sync::Arc;
mod pages;
