use super::support::*;
use anyhow::Context as _;

struct RejectAfterWrite;
impl PgEffect for RejectAfterWrite {
    type Item = Event;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        s: &ProjectionScope,
        e: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        Write.apply(tx, s, e).await?;
        Err(rejected(e))
    }
}
#[tokio::test]
async fn rejected_write_and_later_delivery_share_one_receipt() -> anyhow::Result<()> {
    prove(async |db, f| {
        let c = f.control();
        let first = f.event(0, "one")?;
        let reject = f.worker(RejectAfterWrite).await?;
        let error = reject
            .execute(None, &first, &c)
            .await
            .err()
            .context("rejected effect was committed")?;
        assert_eq!(error.kind(), ErrorKind::Rejected);
        f.receipt("one", None, false).await?;
        durable(&db.admin, None, &[], &[]).await?;
        let exec = f.worker(Write).await?;
        assert_eq!(exec.execute(None, &first, &c).await?, ApplyOutcome::Applied);
        f.receipt("one", Some(first.position()), true).await?;
        let changed = Event::new(
            f.scope.source().clone(),
            Position::new(1)?,
            "one",
            b"changed".to_vec(),
        )?;
        let conflict = exec
            .execute(Some(first.position()), &changed, &c)
            .await
            .err()
            .context("changed payload settled under an existing ID")?;
        assert_eq!(conflict.kind(), ErrorKind::Conflict);
        f.receipt("one", Some(first.position()), true).await?;
        durable(&db.admin, Some(0), &["one"], &["one"]).await?;
        let later = f.event(1, "one")?;
        assert_eq!(
            exec.execute(Some(first.position()), &later, &c).await?,
            ApplyOutcome::Duplicate
        );
        f.receipt("one", Some(later.position()), true).await?;
        durable(&db.admin, Some(1), &["one"], &["one"]).await
    })
    .await
}

#[tokio::test]
async fn later_delivery_respects_the_imported_baseline() -> anyhow::Result<()> {
    let seed = Event::new(
        scope()?.source().clone(),
        Position::new(5)?,
        "existing",
        b"existing".to_vec(),
    )?;
    let start = GenerationStart::after(
        seed.position(),
        vec![rss_projection::BaselineReceipt::from_event(&seed)],
    )?;
    prove_start(start, ReplayBound::Live, async |db, f| {
        let c = f.control();
        let at = Some(seed.position());
        f.receipt("existing", at, true).await?;
        let worker = f.worker(Write).await?;
        let later = f.event(6, "existing")?;
        assert_eq!(
            worker.execute(at, &later, &c).await?,
            ApplyOutcome::Duplicate
        );
        f.receipt("existing", Some(later.position()), true).await?;
        durable(&db.admin, Some(6), &["existing"], &[]).await
    })
    .await
}
