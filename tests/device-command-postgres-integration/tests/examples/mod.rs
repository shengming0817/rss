use super::support::*;
use anyhow::{Context, Result, ensure};
use std::time::Duration;

#[tokio::test]
async fn example_consumer() -> Result<()> {
    with_database(async |pg, owner, _end| {
        tokio::time::timeout(Duration::from_secs(44), consume(pg, owner))
            .await
            .context("PG example behavior timed out")?
    })
    .await
}

async fn consume(pg: &testkit::DedicatedPg, owner: &sqlx::PgPool) -> Result<()> {
    let p = pg.params();
    let storage = crate::fence_fixture::storage();
    let input = serde_json::json!({
        "host": p.host, "port": p.port, "database": p.database,
        "username": "device_runtime", "password": "fixture-only", "pg_ca": pg.ca_pem(),
        "tenant": TENANT, "target": storage.target(), "lineage": storage.lineage(), "epoch": 1,
    });
    match std::env::var("RSS_DEVICE_COMMAND_EXAMPLE") {
        Ok(binary) => {
            ensure!(!binary.is_empty(), "empty external example selection");
            testkit::example_process::run_binary(&binary, &input, Duration::from_secs(35)).await?;
            eprintln!("external-provider-consumer PASS {binary}");
        }
        Err(std::env::VarError::NotPresent) => {
            rss_examples::device_command::run(serde_json::from_value(input)?).await?;
        }
        Err(error) => return Err(error.into()),
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_device_command.commands
         WHERE tenant_id=$1::uuid AND command_id='example' AND status='applied'",
    )
    .bind(TENANT)
    .fetch_one(owner)
    .await?;
    ensure!(count == 1, "durable example result missing");
    Ok(())
}
