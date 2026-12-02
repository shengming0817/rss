use crate::{
    barrier,
    pg::{self, TENANT},
    support::*,
};
use rss_ledger::Sequence;
use rss_ledger_postgres::{Error, PgLedger, ReadLimit};
use sqlx::Row;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn window_uses_one_snapshot_and_charges_its_authenticated_predecessor() -> anyhow::Result<()>
{
    pg::prove(SCHEMAS, async |db| {
        let cancel = CancellationToken::new();
        let c = control(&cancel)?;
        let store = PgLedger::new(db.writer.clone(), auth()?, &c).await?;
        let first = request(TENANT, "é", b"old")?;
        let a = committed(store.append(&first, &c).await)?;
        // Pause the exact window statement after acquiring its statement snapshot.
        let mut lock = db.admin.begin().await?;
        let blocker = barrier::pid(&mut lock).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(3460)")
            .execute(&mut *lock)
            .await?;
        let mut reader = pg::begin(&db.writer, TENANT).await?;
        let waiter = barrier::pid(&mut reader).await?;
        const GATED: &str = concat!(
            "WITH gate AS MATERIALIZED (SELECT pg_advisory_xact_lock(3460))
            SELECT w.* FROM gate CROSS JOIN LATERAL (",
            include_str!("../../../../crates/ledger-postgres/src/window.sql"),
            ") w"
        );
        let old = sqlx::query(GATED)
            .bind(TENANT)
            .bind("ledger")
            .bind(0_i64)
            .bind(1_i64)
            .bind(4096_i64)
            .bind("test-key")
            .bind(rss_ledger::V1_ENTRY_FIXED_BYTES as i64)
            .bind(rss_ledger::MAX_PAYLOAD_BYTES as i64)
            .fetch_all(&mut *reader);
        let advance = async {
            assert_eq!(barrier::waiting(&db.admin, blocker, None).await?, waiter);
            let next = committed(store.append(&request(TENANT, "二", b"new")?, &c).await)?;
            lock.rollback().await?;
            Ok::<_, anyhow::Error>(next)
        };
        let (old, next) = tokio::join!(old, advance);
        let b = next?;
        let old = old?;
        assert_eq!(old.len(), 2);
        for row in old {
            if row.try_get::<bool, _>("header")? {
                assert_eq!(row.try_get::<i64, _>("observed_tail")?, 0);
            } else {
                assert_eq!(row.try_get::<Vec<u8>, _>("payload")?, b"old");
            }
        }
        reader.rollback().await?;
        let total = u64::try_from(a.entry().encoded_len() + b.entry().encoded_len())?;
        let window = async |bytes| {
            committed(
                store
                    .read_window(
                        first.ledger(),
                        Sequence::new(1),
                        ReadLimit::new(1, bytes)?,
                        &c,
                    )
                    .await,
            )
        };
        let page = window(total).await?;
        assert_eq!(page.observed_tail(), Some(Sequence::new(1)));
        assert_eq!(page.predecessor(), Some(a.entry()));
        assert_eq!(page.verified().entries(), std::slice::from_ref(b.entry()));
        assert!(matches!(
            window(total - 1).await,
            Err(Error::ReadBudgetExceeded)
        ));
        sqlx::query("UPDATE rss_ledger.entries SET payload='bad'::bytea WHERE seq=0")
            .execute(&db.admin)
            .await?;
        assert!(matches!(
            window(total).await,
            Err(Error::Protocol(rss_ledger::Error::Authentication))
        ));
        sqlx::query("DELETE FROM rss_ledger.entries WHERE seq=0")
            .execute(&db.admin)
            .await?;
        assert!(matches!(
            window(total).await,
            Err(Error::Protocol(rss_ledger::Error::SequenceGap))
        ));
        Ok(())
    })
    .await
}
