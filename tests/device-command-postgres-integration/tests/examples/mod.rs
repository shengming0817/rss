use super::support::*;
use anyhow::{Result, ensure};
use std::time::Duration;
#[tokio::test]
async fn example_consumer() -> Result<()> {
    run(async |db| {
        let p=db.pg.params();
        let input = serde_json::json!({
            "host": p.host, "port": p.port, "database": p.database,
            "username": "device_runtime", "password": "fixture-only",
            "pg_ca": db.pg.ca_pem(), "tenant": TENANT,
            "target":crate::fence_fixture::storage().target(),"lineage":crate::fence_fixture::storage().lineage(),"epoch":1});
        match std::env::var("RSS_DEVICE_COMMAND_EXAMPLE") {
            Ok(binary) => {
                ensure!(!binary.is_empty(),"empty external example selection");
                testkit::example_process::run_binary(&binary,&input,Duration::from_secs(38)).await?;
                eprintln!("external-provider-consumer PASS {binary}");
            }
            Err(std::env::VarError::NotPresent) => rss_examples::device_command::run(serde_json::from_value(input)?).await?,
            Err(error) => return Err(error.into()),
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rss_device_command.commands
             WHERE tenant_id=$1::uuid AND command_id='example' AND status='applied'",
        )
        .bind(TENANT)
        .fetch_one(&db.owner)
        .await?;
        ensure!(count==1,"durable example result missing");
        Ok(())
    }).await
}
