// Compiled as a separate Cargo test target only in the extracted library revision.
#[path = "../../fixtures/pg_roles.rs"]
mod pg;
#[path = "cases/support.rs"]
mod support;
#[path = "cases/workload.rs"]
mod workload;

#[tokio::test]
async fn record_revision_sample() -> anyhow::Result<()> {
    let config = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
    support::prove(async |db, f| {
        let rows = workload::observe(db, f, &config).await?;
        std::fs::write(
            std::env::var("PROJECTION_SAMPLE")?,
            serde_json::to_vec(&rows)?,
        )?;
        Ok(())
    })
    .await
}
