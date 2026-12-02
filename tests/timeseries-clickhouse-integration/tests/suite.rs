/* rss-ci
[[risk_group]]
id = "timeseries-clickhouse.consumer"
owner_package = "rss-timeseries-clickhouse"
owns_containers = true
*/
#[path = "support/deployment.rs"]
mod deployment;
use deployment::{OTHER, TENANT};
use std::time::Duration;
mod examples {
    use super::*;
    #[tokio::test]
    async fn example_consumer() -> anyhow::Result<()> {
        deployment::run("ch-example", async |f, _admin| {
            deployment::behavior(async {
                let mut input = testkit::example_process::pg_input(f.pg, "ch_runtime", TENANT);
                input["endpoint"] = serde_json::json!(f.ch.endpoint());
                input["ch_ca"] = serde_json::json!(f.ch.ca_pem());
                input["reader"] = serde_json::json!("ch_reader");
                input["other_tenant"] = serde_json::json!(OTHER);
                input["other_reader"] = serde_json::json!("ch_other");
                input["writer"] = serde_json::json!("ch_writer");
                input["maintenance"] = serde_json::json!("ch_maint");
                input["ch_password"] = serde_json::json!("fixture-only");
                input["cursor_key"] = serde_json::to_value([42; 32])?;
                match std::env::var("RSS_CH_EXAMPLE") {
                    Ok(binary) => {
                        testkit::example_process::run_binary(
                            &binary,
                            &input,
                            Duration::from_secs(90),
                        )
                        .await?;
                        eprintln!("external-provider-consumer PASS {binary}");
                    }
                    Err(std::env::VarError::NotPresent) => {
                        rss_examples::timeseries_clickhouse::run(serde_json::from_value(input)?)
                            .await?
                    }
                    Err(e) => return Err(e.into()),
                }
                Ok(())
            })
            .await
        })
        .await
    }
}
