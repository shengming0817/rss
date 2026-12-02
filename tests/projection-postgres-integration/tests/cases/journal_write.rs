use super::{barrier, pg, support::*};
use anyhow::Context as _;
use rss_projection_postgres::append_in_transaction;

#[tokio::test]
async fn caller_owns_visibility_order_and_skipped_positions() -> anyhow::Result<()> {
    prove(async |db, f| {
        let source = f.scope.source();
        let c = f.control();
        let other = SourceScope::new(
            rss_request_context::TenantId::parse(pg::OTHER)?,
            source.source(),
        )?;
        let mut denied = pg::begin(&db.writer, pg::TENANT).await?;
        let err = append_in_transaction(&mut denied, &other, "foreign", b"x", &c)
            .await
            .err()
            .context("foreign write succeeded")?;
        assert_eq!(err.kind(), ErrorKind::ScopeMismatch);
        denied.rollback().await?;
        assert_eq!(f.store.high_water(&other, &c).await?, None);
        let mut aborted = pg::begin(&db.writer, pg::TENANT).await?;
        assert_eq!(
            append_in_transaction(&mut aborted, source, "aborted", b"x", &c).await?,
            Position::new(0)?
        );
        sqlx::query("INSERT INTO public.business_changes VALUES ('aborted')")
            .execute(&mut *aborted)
            .await?;
        assert_eq!(f.store.high_water(source, &c).await?, None);
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?,
            0
        );
        aborted.rollback().await?;

        let mut first = pg::begin(&db.writer, pg::TENANT).await?;
        let pid = barrier::pid(&mut first).await?;
        let pos = append_in_transaction(&mut first, source, "first", b"a", &c).await?;
        assert_eq!(pos, Position::new(0)?);
        sqlx::query("INSERT INTO public.business_changes VALUES ('first')")
            .execute(&mut *first)
            .await?;
        let next = async {
            let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
            let pos = append_in_transaction(&mut tx, source, "next", b"b", &c).await?;
            tx.commit().await?;
            anyhow::Ok(pos)
        };
        let release = async {
            barrier::waiting(&db.admin, pid, None).await?;
            assert_eq!(f.store.high_water(source, &c).await?, None);
            assert_eq!(
                pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?,
                0
            );
            first.commit().await?;
            anyhow::Ok(())
        };
        let (next, ()) = tokio::try_join!(next, release)?;
        assert_eq!(next, Position::new(1)?);
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT event_id FROM rss_projection.events ORDER BY position")
                .fetch_all(&db.admin)
                .await?;
        assert_eq!(ids, ["first", "next"]);
        let effects: Vec<String> = sqlx::query_scalar("SELECT id FROM public.business_changes")
            .fetch_all(&db.admin)
            .await?;
        assert_eq!(effects, ["first"]);
        let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
        assert_eq!(
            append_in_transaction(&mut tx, source, "first", b"a", &c).await?,
            pos
        );
        assert_eq!(
            append_in_transaction(&mut tx, source, "first", b"changed", &c)
                .await
                .err()
                .context("changed payload was admitted")?
                .kind(),
            ErrorKind::Conflict
        );
        tx.rollback().await?;
        assert_eq!(f.store.high_water(source, &c).await?, Some(next));
        Ok(())
    })
    .await
}
