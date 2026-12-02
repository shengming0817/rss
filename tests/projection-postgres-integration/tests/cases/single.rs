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
