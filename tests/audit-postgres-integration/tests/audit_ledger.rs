/* rss-ci
[[risk_group]]
id = "audit.ledger"
owner_package = "rss-audit-postgres"
no_default_features = true
features = ["ledger"]
inputs = ["src/verified.rs"]
*/
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
pub mod support;
use rss_audit_postgres::{Error, Integrity, PgAudit};
use rss_ledger::Sequence;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn audit_conflict_rolls_back_the_chain_and_verified_read_checks_the_row() -> anyhow::Result<()>
{
    pg::prove(&[support::AUDIT, support::LEDGER], async |db| {
        let cancel = CancellationToken::new();
        let c = support::control(&cancel)?;
        let plain =
            PgAudit::new(db.writer.clone(), Integrity::Plain, support::budget()?, &c).await?;
        let ledger = PgAudit::new(
            db.writer.clone(),
            support::integrity()?,
            support::budget()?,
            &c,
        )
        .await?;
        let old = support::record(pg::TENANT, "plain", b"first")?;
        support::committed(plain.append(&old, &c).await)?;
        let fresh = support::record(pg::TENANT, "linked", b"body")?;
        let mut tx = pg::begin(&db.writer, pg::TENANT).await?;
        let batch = [fresh.clone(), old.clone()];
        assert!(matches!(
            ledger
                .append_batch_in_transaction(&mut tx, ledger.try_admit(&batch)?, &c)
                .await,
            Err(Error::Conflict)
        ));
        let staged: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_ledger.entries")
            .fetch_one(&mut *tx)
            .await?;
        assert!(staged > 0);
        tx.rollback().await?;
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.heads").await?,
            0
        );
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
            0
        );
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_audit.records").await?,
            1
        );
        let first = support::committed(ledger.append(&fresh, &c).await)?;
        let replay = support::committed(ledger.append(&fresh, &c).await)?;
        assert!(first.inserted() && !replay.inserted());
        assert_eq!(replay.record().ledger_sequence(), Some(0));
        assert_eq!(replay.record().position(), first.record().position());
        let limit = rss_ledger_postgres::ReadLimit::new(1, 4096)?;
        let verify = async || {
            support::committed(
                ledger
                    .read_verified(fresh.identity().tenant(), Sequence::new(0), limit, &c)
                    .await,
            )
        };
        let window = verify().await?;
        assert_eq!(window.records().len(), 1);
        assert_eq!(window.records()[0].sequence(), Sequence::new(0));
        sqlx::query(
            "UPDATE rss_audit.records SET recorded_at=recorded_at+1 WHERE event_id='linked'",
        )
        .execute(&db.admin)
        .await?;
        assert!(matches!(verify().await, Err(Error::StorageContract)));
        sqlx::query(
            "UPDATE rss_audit.records SET recorded_at=recorded_at-1 WHERE event_id='linked'",
        )
        .execute(&db.admin)
        .await?;
        sqlx::query("UPDATE rss_audit.records SET ledger_sequence=1 WHERE event_id='linked'")
            .execute(&db.admin)
            .await?;
        assert!(matches!(verify().await, Err(Error::StorageContract)));
        sqlx::query(
            "UPDATE rss_audit.records SET ledger_sequence=0,canonical=$1 WHERE event_id='linked'",
        )
        .bind(old.canonical_bytes())
        .execute(&db.admin)
        .await?;
        assert!(matches!(verify().await, Err(Error::StorageContract)));
        Ok(())
    })
    .await
}
