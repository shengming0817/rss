/* rss-ci
[[risk_group]]
id = "timescale.shared-consumer"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "shared"
[[risk_group]]
id = "timescale.native-consumer"
owner_package = "rss-timeseries-postgres"
owns_containers = true
namespace = "native"
inputs = ["src/maintain/native.rs", "src/timescale/native.sql"]
*/
#[path = "../../fixtures/timeseries_roles.rs"]
mod roles;
use roles::{GRANTS, ROLES, TENANT};
use std::time::Duration;
mod examples;

mod shared {
    #[tokio::test]
    async fn example() -> anyhow::Result<()> {
        super::examples::run(false).await
    }
}
mod native {
    #[tokio::test]
    async fn example() -> anyhow::Result<()> {
        super::examples::run(true).await
    }
}
