use super::*;
#[tokio::test]
#[ignore = "initialized by the measurement parent"]
async fn seed() -> anyhow::Result<()> {
    let (input, shape): (rss_examples::pg::Input, String) = rss_examples::pg::read()?;
    let pool = input.pool().await?;
    transfer::seed(pool.clone(), &shape).await?;
    pool.close().await;
    Ok(())
}
