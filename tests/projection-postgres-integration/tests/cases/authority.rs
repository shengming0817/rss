use super::support::*;
use anyhow::Context as _;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Default)]
struct ObservedWrite(Arc<AtomicBool>);
impl PgEffect for ObservedWrite {
    type Item = Event;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        scope: &ProjectionScope,
        event: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        self.0.store(true, Ordering::SeqCst);
        Write.apply(tx, scope, event).await
    }
}

#[tokio::test]
async fn definition_epoch_and_expected_position_each_fence_writes() -> anyhow::Result<()> {
    prove(async |db, f| {
        let c = f.control();
        let first = f.event(0, "old")?;
        let effect = ObservedWrite::default();
        let original = f.worker(effect.clone()).await?;
        let wrong = DefinitionIdentity::new([8; 32]);
        let Err(error) = f.store.takeover(&f.scope, &wrong, &c).await else {
            anyhow::bail!("different definition acquired a claim")
        };
        assert_eq!(error.kind(), ErrorKind::Conflict);
        assert_eq!(
            original.execute(None, &first, &c).await?,
            ApplyOutcome::Applied
        );
        assert!(effect.0.swap(false, Ordering::SeqCst));
        let current = f.worker(effect.clone()).await?;
        let next = f.event(1, "new")?;
        for (exec, expected) in [(&original, Some(first.position())), (&current, None)] {
            assert_eq!(
                exec.execute(expected, &next, &c)
                    .await
                    .err()
                    .context("stale writer succeeded")?
                    .kind(),
                ErrorKind::Fenced
            );
            assert!(
                !effect.0.load(Ordering::SeqCst),
                "fenced request entered application SQL"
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

#[tokio::test]
async fn runtime_admission_rejects_direct_component_writes() -> anyhow::Result<()> {
    prove(async |db, f| {
        sqlx::query("GRANT UPDATE(position) ON rss_projection.checkpoints TO proof_writer")
            .execute(&db.admin)
            .await?;
        let c = f.control();
        let error = PgStore::new(db.writer.clone(), &c)
            .await
            .err()
            .context("runtime with direct checkpoint mutation was admitted")?;
        assert_eq!(error.kind(), ErrorKind::StorageContract);
        sqlx::query("REVOKE UPDATE(position) ON rss_projection.checkpoints FROM proof_writer")
            .execute(&db.admin)
            .await?;
        PgStore::new(db.writer.clone(), &c).await?;
        Ok(())
    })
    .await
}
