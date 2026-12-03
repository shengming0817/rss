/* rss-ci
[[risk_group]]
id = "observation-postgres.source-page"
owner_package = "rss-observation-postgres"
namespace = "budgets"
no_default_features = true
features = ["source"]
owns_containers = true
test_inputs = ["tests/source/budgets.rs"]
inputs = ["src/projection.rs","src/projection/page.sql"]
[[risk_group]]
id = "observation-postgres.source-floor"
owner_package = "rss-observation-postgres"
namespace = "floor"
no_default_features = true
features = ["source"]
owns_containers = true
test_inputs = ["tests/source/floor.rs"]
inputs = ["src/maintenance.rs","src/projection.rs","src/projection/page.sql"]
[[risk_group]]
id = "observation-postgres.page-access"
owner_package = "rss-observation-postgres"
namespace = "page_access"
no_default_features = true
features = ["source"]
owns_containers = true
role = "scale"
test_inputs = ["tests/source/page_access.rs"]
scale_inputs = ["migrations/","src/projection/page.sql","src/projection.rs"]
scale_excludes = ["src/projection/local.rs"]
*/
mod page_access;
#[path = "../../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../support/plan.rs"]
mod plan;
#[path = "../support/mod.rs"]
pub mod support;
use rss_observation::*;
use rss_observation_postgres::PgStore;
use std::time::Duration;
use support::*;
#[path = "../support/source.rs"]
pub mod source_support;
use source_support::*;
use std::sync::Arc;
mod budgets;
mod floor;
