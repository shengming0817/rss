/* rss-ci
[[risk_group]]
id = "ledger.messaging"
owner_package = "rss-ledger-postgres"
no_default_features = true
features = ["messaging"]
inputs = ["src/messaging.rs"]
*/
#[path = "../../fixtures/message_fence.rs"]
pub mod message_fence;
#[path = "support/pg_message_owner.rs"]
pub mod message_owner;
#[path = "support/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
pub mod support;
use rss_transactional_messaging_postgres::PgError;
use std::sync::Arc;

#[tokio::test]
async fn borrowed_entry_disappears_when_message_owner_rolls_back() -> anyhow::Result<()> {
    pg::prove_with(support::SCHEMAS, message_owner::install, async |db| {
        let runtime = message_owner::connect(db).await?;
        let request = support::request(pg::TENANT, "from-message", b"only-staged")?;
        let auth = Arc::new(support::auth()?);
        let attempt = runtime
            .local_tx(
                message_owner::execution()?,
                message_owner::deadline()?,
                move |tx| {
                    Box::pin(async move {
                        let staged = rss_ledger_postgres::append_in(tx, auth, &request).await?;
                        assert!(staged.inserted());
                        Err::<(), _>(PgError::from(rss_ledger_postgres::Error::Rejected))
                    })
                },
            )
            .await;
        assert!(attempt.fold(
            |_| false,
            |_| false,
            |e| e.kind() == rss_transactional_messaging::error::MessagingErrorKind::Permanent,
            |_| false,
            |_| false,
            |_| false
        ));
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.heads").await?,
            0
        );
        assert_eq!(
            pg::count(&db.admin, "SELECT count(*) FROM rss_ledger.entries").await?,
            0
        );
        runtime.close().await;
        Ok(())
    })
    .await
}
