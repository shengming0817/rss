use super::{pg, support::*};
use rss_projection::PageBudget;
use rss_projection::ReadPage;
use rss_projection_postgres::append_in_transaction;
use rss_request_context::TenantId;
const PAGE_SQL: &str = include_str!("../../../../crates/projection-postgres/src/journal_page.sql");

#[tokio::test]
async fn body_budget_and_tenant_source_keys_bound_database_rows() -> anyhow::Result<()> {
    prove(async |db, f| {
        let source = f.scope.source();
        let c = f.control();
        let other = SourceScope::new(TenantId::parse(pg::OTHER)?, source.source())?;
        let neighbor = SourceScope::new(source.tenant(), "neighbor")?;
        let large = vec![17; Event::MAX_PAYLOAD_BYTES as usize];
        for (stream, rows) in [
            (
                source,
                vec![("a", &b"abc"[..]), ("b", &b"de"[..]), ("c", &large[..])],
            ),
            (&neighbor, vec![("neighbor", &b"n"[..])]),
            (&other, vec![("other", &b"o"[..])]),
        ] {
            let mut tx = pg::begin(&db.writer, &stream.tenant().to_string()).await?;
            for (id, bytes) in rows {
                append_in_transaction(&mut tx, stream, id, bytes, &c).await?;
            }
            tx.commit().await?;
        }
        let a = Event::new(source.clone(), Position::new(0)?, "a", b"abc".to_vec())?;
        let b = Event::new(source.clone(), Position::new(1)?, "b", b"de".to_vec())?;
        for (rows, bytes, expected) in [
            (1, 5, vec![a.clone()]),
            (3, 4, vec![a.clone()]),
            (3, 5, vec![a, b.clone()]),
        ] {
            assert_eq!(
                f.store
                    .read(source, None, PageBudget::new(rows, bytes)?, &c)
                    .await?,
                ReadPage::Events(expected)
            );
        }
        let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
        let visible: Vec<String> =
            sqlx::query_scalar("SELECT event_id FROM rss_projection.events ORDER BY event_id")
                .fetch_all(&mut *tx)
                .await?;
        assert_eq!(visible, ["a", "b", "c", "neighbor"]);
        let row: (i64, i32, Option<String>, Option<Vec<u8>>) = sqlx::query_as(PAGE_SQL)
            .bind(pg::TENANT)
            .bind(source.source())
            .bind(1_i64)
            .bind(3_i64)
            .bind(5_i64)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(row, (2, Event::MAX_PAYLOAD_BYTES as i32, None, None));
        tx.commit().await?;
        let last = Position::new(2)?;
        assert_eq!(
            f.store
                .read(source, Some(b.position()), PageBudget::new(3, 5)?, &c)
                .await?,
            ReadPage::Blocked {
                position: last,
                required_bytes: Event::MAX_PAYLOAD_BYTES
            }
        );
        assert_eq!(
            f.store
                .read(
                    source,
                    Some(b.position()),
                    PageBudget::new(3, Event::MAX_PAYLOAD_BYTES)?,
                    &c
                )
                .await?,
            ReadPage::Events(vec![Event::new(source.clone(), last, "c", large)?])
        );
        Ok(())
    })
    .await
}
