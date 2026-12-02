use crate::support::*;
use anyhow::{Context, Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_core::directory::AccountQuery;
use rss_identity_postgres::AuthorityError;

#[tokio::test]
async fn continuation_survives_unrelated_change_and_rejects_changed_membership() -> Result<()> {
    run(Integrity::Plain, None, async |f| {
        f.store
            .create_local_account(f.actor().await?, login("second"), password(), deadline())
            .await?;
        let q = AccountQuery::parse(None, None, Some("principalId"), None, 1)?;
        let first = f
            .store
            .list_accounts(f.actor().await?, q.clone(), None, deadline())
            .await?;
        let [head] = first.accounts.as_slice() else {
            anyhow::bail!("expected one first row")
        };
        let cursor = first.next_cursor.context("expected second page")?;
        let page = async || {
            f.store
                .list_accounts(
                    f.actor().await?,
                    q.clone(),
                    Some(cursor.clone()),
                    deadline(),
                )
                .await
                .map_err(anyhow::Error::from)
        };
        let next = page().await?;
        // Another session changes the login facts, outside this query's selected fields.
        f.store
            .login_local(
                binding(f.key.tenant),
                login("admin"),
                password(),
                source(),
                None,
                deadline(),
            )
            .await?;
        let replay = page().await?;
        let [row] = replay.accounts.as_slice() else {
            anyhow::bail!("expected one remaining row")
        };
        ensure!(
            replay.next_cursor.is_none()
                && row.principal_id != head.principal_id
                && row.principal_id == next.accounts.first().context("next account")?.principal_id
        );
        f.store
            .create_local_account(f.actor().await?, login("third"), password(), deadline())
            .await?;
        ensure!(matches!(
            f.store
                .list_accounts(f.actor().await?, q, Some(cursor), deadline())
                .await,
            Err(AuthorityError::CursorInvalidated)
        ));
        Ok(())
    })
    .await
}
