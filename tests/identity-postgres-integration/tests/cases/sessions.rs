use crate::support::*;
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::AuthorityError;
use rss_request_context::{Deadline, ExecutionTimer};
use std::time::Duration;
#[tokio::test]
async fn concurrent_refresh_has_one_winner_and_revocation_invalidates_it() -> Result<()> {
    run(Integrity::Plain, None, refresh).await
}

async fn refresh(f: &Fixture) -> Result<()> {
    let scope = binding(f.key.tenant);
    let session = f
        .store
        .login_local(
            scope,
            login("admin"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let (a, b) = tokio::join!(
        f.store.refresh_session(scope, secret(&session), deadline()),
        f.store.refresh_session(scope, secret(&session), deadline())
    );
    let winner = match (a, b) {
        (Ok(w), Err(AuthorityError::Rejected)) | (Err(AuthorityError::Rejected), Ok(w)) => w,
        _ => anyhow::bail!("refresh did not settle one winner"),
    };
    ensure!(matches!(
        f.store
            .inspect_session(scope, secret(&session), deadline())
            .await,
        Err(AuthorityError::Rejected)
    ));
    let fresh = f
        .store
        .inspect_session(scope, secret(&winner), deadline())
        .await?;
    f.store.revoke_current_session(fresh, deadline()).await?;
    ensure!(matches!(
        f.store
            .inspect_session(scope, secret(&winner), deadline())
            .await,
        Err(AuthorityError::Rejected)
    ));
    Ok(())
}
#[tokio::test]
async fn lock_wait_keeps_original_proof_deadline_and_unrelated_account_progresses() -> Result<()> {
    run(Integrity::Plain, None, lock_wait).await
}

async fn lock_wait(f: &Fixture) -> Result<()> {
    let unrelated = f
        .store
        .create_local_account(
            f.actor().await?,
            login("independent"),
            password(),
            deadline(),
        )
        .await?
        .key();
    let scope = binding(f.key.tenant);
    let other = f
        .store
        .login_local(
            scope,
            login("independent"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let issued = f
        .store
        .login_local(
            scope,
            login("admin"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let cutoff = Deadline::from_timeout(&TestClock, Duration::from_secs(2))?;
    let proof = f
        .store
        .inspect_session(scope, secret(&issued), cutoff)
        .await?;
    let mut gate = f.owner.begin().await?;
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM identity_authority.accounts WHERE tenant_id=$1::uuid AND principal_id=$2 FOR UPDATE").bind(A).bind(f.key.principal.as_uuid()).fetch_one(&mut *gate).await?;
    let store = f.store.clone();
    let target = f.key;
    let waiting = tokio::spawn(async move { store.read_account(proof, target, deadline()).await });
    crate::lock::wait_for_lock(f, pid, 1).await?;
    ensure!(
        f.store
            .authenticate_session(scope, secret(&other), deadline())
            .await?
            .account()
            == unrelated
    );
    TestClock.sleep_until(cutoff).await;
    gate.commit().await?;
    ensure!(matches!(waiting.await?, Err(AuthorityError::Rejected)));
    Ok(())
}
