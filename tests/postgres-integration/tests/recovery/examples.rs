#[tokio::test]
async fn example_consumer() -> anyhow::Result<()> {
    crate::fixture::run(scenario).await
}
async fn scenario(f: &crate::fixture::Fixture) -> anyhow::Result<()> {
    let input = f.input("recovery_operator");
    match std::env::var("RSS_RECOVERY_EXAMPLE") {
        Ok(binary) => {
            testkit::example_process::run_binary(
                &binary,
                &input,
                std::time::Duration::from_secs(60),
            )
            .await?;
            eprintln!("external-provider-consumer PASS {binary}");
        }
        Err(std::env::VarError::NotPresent) => {
            rss_examples::recovery::run(serde_json::from_value(input)?).await?
        }
        Err(e) => return Err(e.into()),
    }
    let status: String = sqlx::query_scalar(
        "SELECT status FROM rss_transactional_messaging.outbox WHERE message_id='redrive-example'",
    )
    .fetch_one(&f.admin)
    .await?;
    anyhow::ensure!(
        status == "pending",
        "redrive did not restore pending delivery"
    );
    let receipts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.recovery_operations")
            .fetch_one(&f.admin)
            .await?;
    anyhow::ensure!(receipts == 1, "exact redrive receipt missing or duplicated");
    Ok::<_, anyhow::Error>(())
}
