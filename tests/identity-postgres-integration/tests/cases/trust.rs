use crate::{support::*, upstream::*};
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::Authority;
#[tokio::test]
async fn trust_withdrawal_filters_the_same_session_that_authentication_rejects() -> Result<()> {
    run(Integrity::Plain, Some(ScriptedOidc::new(true)), exercise).await
}

async fn exercise(f: &Fixture) -> Result<()> {
    let s = service(f);
    let provider = enabled(f, &s).await?;
    sqlx::query(
        "INSERT INTO identity_authority.external_identities VALUES($1::uuid,$2,$3,$4::uuid,$5,$6)",
    )
    .bind(A)
    .bind(uuid::Uuid::new_v4())
    .bind(f.key.principal.as_uuid())
    .bind(provider.id.to_string())
    .bind(provider.settings.issuer().as_str())
    .bind("oidc:manager")
    .execute(&f.owner)
    .await?;
    let oidc = issued(finish(&s, begin(f, &s, &provider).await?, "manager").await?);
    sqlx::query("UPDATE identity_authority.sessions SET session_id=$2 WHERE session_id=$1")
        .bind(oidc.view().id.as_uuid())
        .bind(uuid::Uuid::from_u128(1))
        .execute(&f.owner)
        .await?;
    let scope = binding(f.key.tenant);
    let local = f.actor().await?.view().id;
    let id = f
        .store
        .inspect_session(scope, secret(&oidc), deadline())
        .await?
        .view()
        .id;
    let approved = f
        .store
        .list_sessions(f.actor().await?, None, 100, deadline())
        .await?;
    ensure!(approved.sessions.iter().any(|row| row.id == id));
    let withdrawn = Authority::connect_runtime(
        f.runtime.clone(),
        f.kdf.clone(),
        f.config.clone().with_oidc(ScriptedOidc::new(false)),
        scope,
        Manager::for_account(f.key),
        deadline(),
    )
    .await?;
    visible_after_cursor(f, &withdrawn, local, id).await?;
    ensure!(matches!(
        withdrawn
            .inspect_session(scope, secret(&oidc), deadline())
            .await,
        Err(rss_identity_postgres::AuthorityError::Rejected)
    ));
    Ok(())
}

async fn visible_after_cursor(
    f: &Fixture,
    withdrawn: &Authority,
    local: rss_identity_core::SessionId,
    id: rss_identity_core::SessionId,
) -> Result<()> {
    let first = withdrawn
        .list_sessions(f.actor().await?, None, 1, deadline())
        .await?;
    ensure!(first.sessions.is_empty() && first.next_cursor == Some(id));
    let page = withdrawn
        .list_sessions(f.actor().await?, first.next_cursor, 100, deadline())
        .await?;
    ensure!(
        page.sessions.iter().any(|row| row.id == local)
            && page.sessions.iter().all(|row| row.id != id)
    );
    Ok(())
}
