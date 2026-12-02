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
        // A restrictive policy adds a synchronization point for this reader login only.
        sqlx::raw_sql(
            "CREATE FUNCTION public.pause_window() RETURNS boolean LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(3460); RETURN true; END $$;
            CREATE POLICY fixture_window ON rss_ledger.heads AS RESTRICTIVE
            FOR SELECT TO proof_reader USING (public.pause_window())",
        )
        .execute(&db.admin)
        .await?;
        let mut lock = db.admin.begin().await?;
        let blocker = barrier::pid(&mut lock).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(3460)")
            .execute(&mut *lock)
            .await?;
        let pool = db.reader().await?;
        let mut reader = pg::begin(&pool, TENANT).await?;
        let waiter = barrier::pid(&mut reader).await?;
        let verifier = auth()?;
        let old = rss_ledger_postgres::read_window_in_transaction(
            &mut reader,
            &verifier,
            first.ledger(),
            Sequence::new(0),
            ReadLimit::new(2, 4096)?,
            &c,
        );
        let advance = async {
            assert_eq!(barrier::waiting(&db.admin, blocker, None).await?, waiter);
            let next = committed(store.append(&request(TENANT, "二", b"new")?, &c).await)?;
            lock.rollback().await?;
            anyhow::Ok(next)
        };
        let (old, next) = tokio::join!(old, advance);
        let b = next?;
        let before = old?;
        assert_eq!(before.observed_tail(), Some(Sequence::new(0)));
        assert!(before.predecessor().is_none());
        assert_eq!(before.verified().entries(), std::slice::from_ref(a.entry()));
        reader.rollback().await?;
        pool.close().await;
        let total = u64::try_from(a.entry().encoded_len() + b.entry().encoded_len())?;
        prove_server_budget(db, total).await?;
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

async fn prove_server_budget(db: &pg::Database, total: u64) -> anyhow::Result<()> {
    let mut tx = pg::begin(&db.writer, TENANT).await?;
    for (bytes, admitted) in [(total, true), (total - 1, false)] {
        let rows = sqlx::query(include_str!(
            "../../../../crates/ledger-postgres/src/window.sql"
        ))
        .bind(TENANT)
        .bind("ledger")
        .bind(1_i64)
        .bind(1_i64)
        .bind(i64::try_from(bytes)?)
        .bind("test-key")
        .bind(rss_ledger::V1_ENTRY_FIXED_BYTES as i64)
        .bind(rss_ledger::MAX_PAYLOAD_BYTES as i64)
        .fetch_all(&mut *tx)
        .await?;
        assert_eq!(rows.len(), if admitted { 3 } else { 1 });
        for row in rows {
            let header = row.try_get::<bool, _>("header")?;
            assert_eq!(
                row.try_get::<i32, _>("status")?,
                if admitted { 0 } else { 5 }
            );
            for column in ["previous_tag", "tag", "payload"] {
                assert_eq!(
                    row.try_get::<Option<Vec<u8>>, _>(column)?.is_some(),
                    !header && admitted
                );
            }
        }
    }
    tx.rollback().await?;
    Ok(())
}
