use crate::{
    barrier,
    pg::{self, TENANT},
    support::*,
};
use rss_ledger::Sequence;
use rss_ledger_postgres::{Error, PgLedger, ReadLimit, append_batch_in_transaction};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn contending_replay_serializes_and_late_conflict_rolls_back() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        let cancel = CancellationToken::new();
        let control = control(&cancel)?;
        let auth = auth()?;
        let initial = request(TENANT, "first", b"a")?;
        let store = PgLedger::new(db.writer.clone(), super::support::auth()?, &control).await?;
        let mut first = pg::begin(&db.writer, TENANT).await?;
        let blocker = barrier::pid(&mut first).await?;
        append_batch_in_transaction(&mut first, &auth, std::slice::from_ref(&initial), &control)
            .await?;
        let mut second = pg::begin(&db.writer, TENANT).await?;
        let contender = barrier::pid(&mut second).await?;
        let batch = [
            initial.clone(),
            request(TENANT, "second", b"b")?,
            initial.clone(),
        ];
        let append = append_batch_in_transaction(&mut second, &auth, &batch, &control);
        let release = async {
            assert_eq!(barrier::waiting(&db.admin, blocker, None).await?, contender);
            first.commit().await?;
            Ok::<_, anyhow::Error>(())
        };
        let (outcome, released) = tokio::join!(append, release);
        released?;
        assert_eq!(
            outcome?,
            [
                (Sequence::new(0), false),
                (Sequence::new(1), true),
                (Sequence::new(0), false)
            ]
        );
        second.commit().await?;
        let tail = committed(
            store
                .read_window(
                    initial.ledger(),
                    Sequence::new(0),
                    ReadLimit::new(2, 4096)?,
                    &control,
                )
                .await,
        )?;
        let entries = tail.verified().entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].record_id(), initial.record_id());
        assert_eq!(entries[1].record_id(), batch[1].record_id());
        let head: (i64, Vec<u8>) = sqlx::query_as("SELECT seq,tag FROM rss_ledger.heads")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(head, (1, entries[1].tag().as_bytes().to_vec()));

        // The conflict is with durable history in the next physical batch.
        let mut mixed = (0..32)
            .map(|n| request(TENANT, &format!("fresh-{n}"), b"x"))
            .collect::<anyhow::Result<Vec<_>>>()?;
        mixed.push(request(TENANT, "first", b"different")?);
        let mut tx = pg::begin(&db.writer, TENANT).await?;
        sqlx::query("INSERT INTO public.business_changes VALUES ('attempt')")
            .execute(&mut *tx)
            .await?;
        assert!(matches!(
            append_batch_in_transaction(&mut tx, &auth, &mixed, &control).await,
            Err(Error::Conflict)
        ));
        let staged: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_ledger.entries")
            .fetch_one(&mut *tx)
            .await?;
        assert!(staged > 2, "no earlier chunk was staged");
        tx.rollback().await?;
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
            2
        );
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?,
            0
        );
        let final_head: (i64, Vec<u8>) = sqlx::query_as("SELECT seq,tag FROM rss_ledger.heads")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(final_head, head);
        Ok(())
    })
    .await
}
