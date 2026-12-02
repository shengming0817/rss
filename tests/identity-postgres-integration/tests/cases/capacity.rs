use crate::support::*;
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;

use rss_identity_postgres::*;
use std::time::Duration;

#[tokio::test]
async fn last_password_slot_is_exclusive_and_expiry_releases_it() -> Result<()> {
    run(Integrity::Plain, None, exercise).await
}

async fn exercise(f: &Fixture) -> Result<()> {
    let window = AttemptWindow::new(100_000, 600)?;
    let policy = AuthenticationPolicy::new(window, window, window, 2, 2, Duration::from_secs(30))?;
    let store = Authority::connect_runtime(
        f.runtime.clone(),
        f.kdf.clone(),
        f.config.clone().with_authentication_policy(policy),
        binding(f.key.tenant),
        Manager::for_account(f.key),
        deadline(),
    )
    .await?;
    let bad = async |name: &str| {
        store
            .login_local(
                binding(f.key.tenant),
                login(name),
                password(),
                source(),
                None,
                deadline(),
            )
            .await
    };
    let (a, b) = tokio::join!(bad("left"), bad("right"));
    ensure!(matches!(
        (a, b),
        (Err(AuthorityError::Rejected), Err(AuthorityError::Busy))
            | (Err(AuthorityError::Busy), Err(AuthorityError::Rejected))
    ));
    let occupancy = async || {
        sqlx::query_scalar::<_,i64>("SELECT occupied FROM identity_authority.tenant_state WHERE tenant_id=$1::uuid AND kind='attempt_capacity'").bind(A).fetch_one(&f.owner).await
    };
    ensure!(occupancy().await? == 2);
    sqlx::query("UPDATE identity_authority.password_attempts SET window_until=now()-interval '1 hour' WHERE tenant_id=$1::uuid").bind(A).execute(&f.owner).await?;
    let session = store
        .login_local(
            binding(f.key.tenant),
            login("admin"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    ensure!(
        store
            .inspect_session(binding(f.key.tenant), secret(&session), deadline())
            .await?
            .account()
            == f.key
    );
    ensure!(occupancy().await? == 1);
    Ok(())
}
