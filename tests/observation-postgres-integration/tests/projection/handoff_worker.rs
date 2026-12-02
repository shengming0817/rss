#[tokio::test]
#[ignore = "the parent kills this worker after its first staged fact"]
async fn consume() -> anyhow::Result<()> {
    let input: rss_examples::pg::Input = rss_examples::pg::read()?;
    let report = super::bridge::replay(input.pool().await?).await?;
    anyhow::bail!("worker settled before its parent interrupted it: {report:?}")
}
