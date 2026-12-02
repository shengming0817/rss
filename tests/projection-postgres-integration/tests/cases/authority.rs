use super::support::*;
#[tokio::test]
async fn definition_epoch_and_expected_position_each_fence_writes() -> anyhow::Result<()> {
    prove(async |db, f| {
        let c = f.control();
        let first = f.event(0, "old")?;
        let original = f.worker(Write).await?;
        let wrong = DefinitionIdentity::new([8; 32]);
        let Err(error) = f.store.takeover(&f.scope, &wrong, &c).await else {
            anyhow::bail!("different definition acquired a claim")
        };
        assert_eq!(error.kind(), ErrorKind::Conflict);
        assert_eq!(
            original.execute(None, &first, &c).await?,
            ApplyOutcome::Applied
        );
        let current = f.worker(Write).await?;
        let next = f.event(1, "new")?;
        for (exec, expected) in [(&original, Some(first.position())), (&current, None)] {
            assert_eq!(
                exec.execute(expected, &next, &c).await.unwrap_err().kind(),
                ErrorKind::Fenced
            );
            f.receipt("new", Some(first.position()), false).await?;
            durable(&db.admin, Some(0), &["old"], &["old"]).await?;
        }
        assert_eq!(
            current.execute(Some(first.position()), &next, &c).await?,
            ApplyOutcome::Applied
        );
        durable(&db.admin, Some(1), &["new", "old"], &["new", "old"]).await
    })
    .await
}
