use crate::{
    pg::{self, TENANT},
    support::*,
};
use rss_audit_postgres::{Error, Integrity, PgAudit};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn borrowed_batch_returns_exact_receipts_and_obeys_its_sqlx_owner() -> anyhow::Result<()> {
    pg::prove(&[AUDIT], run).await
}

async fn run(db: &pg::Database) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    let store = PgAudit::new(db.writer.clone(), Integrity::Plain, budget()?, &c).await?;
    let original = record(TENANT, "old", b"content")?;
    let first = committed(store.append(&original, &c).await)?;
    let new = record(TENANT, "new", b"body")?;
    let rows = [new.clone(), original.clone(), new.clone()];
    let mut tx = pg::begin(&db.writer, TENANT).await?;
    sqlx::query("INSERT INTO public.business_changes VALUES ('commit')")
        .execute(&mut *tx)
        .await?;
    let receipts = store
        .append_batch_in_transaction(&mut tx, store.try_admit(&rows)?, &c)
        .await?;
    check_receipts(&receipts, &rows, first.record().position());
    assert_eq!(durable_counts(db).await?, (1, 0));
    tx.commit().await?;
    assert_eq!(durable_counts(db).await?, (2, 1));
    let durable: (i64, i64, Vec<u8>) = sqlx::query_as(
        "SELECT position,recorded_at,canonical FROM rss_audit.records WHERE event_id='new'",
    )
    .fetch_one(&db.admin)
    .await?;
    assert_eq!(
        durable,
        (
            i64::try_from(receipts[0].record().position())?,
            new.recorded_at().unix_seconds(),
            new.canonical_bytes().to_vec()
        )
    );
    abort_conflicting_batch(db, &store).await?;
    concurrent_replay(db, &store).await
}

async fn abort_conflicting_batch(db: &pg::Database, store: &PgAudit) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    let mut tx = pg::begin(&db.writer, TENANT).await?;
    sqlx::query("INSERT INTO public.business_changes VALUES ('abort')")
        .execute(&mut *tx)
        .await?;
    let mixed = [
        record(TENANT, "discard", b"x")?,
        record(TENANT, "old", b"changed")?,
    ];
    assert!(matches!(
        store
            .append_batch_in_transaction(&mut tx, store.try_admit(&mixed)?, &c)
            .await,
        Err(Error::Conflict)
    ));
    tx.rollback().await?;
    assert_eq!(durable_counts(db).await?, (2, 1));
    Ok(())
}

async fn durable_counts(db: &pg::Database) -> anyhow::Result<(i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM rss_audit.records),(SELECT count(*) FROM public.business_changes)").fetch_one(&db.admin).await?)
}

fn check_receipts(
    receipts: &[rss_audit_postgres::StagedAppend],
    rows: &[rss_audit_core::PreparedAuditV1],
    original_position: u64,
) {
    assert_eq!(
        receipts.iter().map(|r| r.inserted()).collect::<Vec<_>>(),
        [true, false, false]
    );
    assert_eq!(receipts[1].record().position(), original_position);
    assert_eq!(
        receipts[0].record().position(),
        receipts[2].record().position()
    );
    for (actual, input) in receipts.iter().zip(rows) {
        assert_eq!(
            actual.record().prepared().canonical_bytes(),
            input.canonical_bytes()
        );
        assert_eq!(actual.record().ledger_sequence(), None);
    }
}

async fn concurrent_replay(db: &pg::Database, store: &PgAudit) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let c = control(&cancel)?;
    let rows = [record(TENANT, "contended", b"identical")?];
    let mut winner = pg::begin(&db.writer, TENANT).await?;
    let blocker = crate::barrier::pid(&mut winner).await?;
    let staged = store
        .append_batch_in_transaction(&mut winner, store.try_admit(&rows)?, &c)
        .await?;
    let retry = store.append(&rows[0], &c);
    let commit = async {
        crate::barrier::waiting(&db.admin, blocker, None).await?;
        winner.commit().await?;
        anyhow::Ok(())
    };
    let (retry, confirmed) = tokio::join!(retry, commit);
    confirmed?;
    let receipt = committed(retry)?;
    assert!(!receipt.inserted());
    assert_eq!(receipt.record().position(), staged[0].record().position());
    assert_eq!(
        receipt.record().prepared().canonical_bytes(),
        rows[0].canonical_bytes()
    );
    Ok(())
}
