//! The component owns provisioning and post-run durable assertions.
use crate::pg;
use std::time::Duration;
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn example_consumer() -> anyhow::Result<()> {
    pg::prove(async |db| {
        let input = db.login.example_input(pg::TENANT);
        match std::env::var("RSS_SAGA_EXAMPLE") {
            Ok(binary) => {
                anyhow::ensure!(!binary.is_empty(), "empty external example selection");
                testkit::example_process::run_binary(&binary, &input, Duration::from_secs(60))
                    .await?;
                eprintln!("external-provider-consumer PASS {binary}");
            }
            Err(std::env::VarError::NotPresent) => {
                rss_examples::saga::run(serde_json::from_value(input)?).await?;
            }
            Err(error) => return Err(error.into()),
        }
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM rss_saga.journal WHERE protected IS NOT NULL")
                .fetch_one(&db.admin)
                .await?;
        anyhow::ensure!(count == 2, "durable example result missing");
        Ok(())
    })
    .await
}
