use super::*;
use bridge::SCHEMAS;
#[tokio::test]
async fn local_recheck_does_not_transfer_a_second_body() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        let bytes = transfer::seed(db, "mixed").await?;
        let id = transfer::container(db).await?;
        let reference = transfer::sample(db, &id, "reference", 1, false).await?;
        let local = transfer::sample(db, &id, "local", 1, false).await?;
        assert_eq!((reference.logical, local.logical), (bytes, bytes));
        assert!(reference.source_bytes >= bytes && local.source_bytes >= bytes);
        assert!(reference.resolve_bytes >= bytes);
        assert!(
            local.resolve_bytes > 0 && local.resolve_bytes < bytes / 2,
            "healthy local resolver transferred {} bytes for {bytes} canonical bytes",
            local.resolve_bytes
        );
        Ok(())
    })
    .await
}
