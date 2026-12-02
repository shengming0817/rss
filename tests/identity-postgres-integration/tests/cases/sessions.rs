use crate::support::*;
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::AuthorityError;
use rss_identity_postgres::{Authority, StorageFailure};
use rss_request_context::{Clock, Deadline, ExecutionTimer};
use tokio::sync::watch;

#[derive(Clone)]
struct ProofClock(watch::Sender<std::time::Instant>);
impl Clock for ProofClock {
    fn now(&self) -> std::time::Instant {
        *self.0.borrow()
    }
}
impl ExecutionTimer for ProofClock {
    async fn sleep_until(&self, deadline: Deadline) {
        let mut clock = self.0.subscribe();
        let _ = clock.wait_for(|now| deadline.is_expired(*now)).await;
    }
}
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
    audit_failure(f, &session).await?;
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

#[allow(
    clippy::cognitive_complexity,
    reason = "observe real lock wait before advancing the independent proof clock"
)]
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
    let clock = ProofClock(watch::channel(TestClock.now()).0);
    let runtime = f.runtime_with_timer(RUNTIME, clock.clone()).await?;
    let issuer = Authority::connect_runtime(
        runtime.clone(),
        f.kdf.clone(),
        f.config.clone(),
        scope,
        Manager::for_account(f.key),
        deadline(),
    )
    .await?;
    let cutoff = Deadline::from_timeout(&clock, Duration::from_secs(30))?;
    let proof = issuer
        .inspect_session(scope, secret(&issued), cutoff)
        .await?;
    let mut gate = f.owner.begin().await?;
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM identity_authority.accounts WHERE tenant_id=$1::uuid AND principal_id=$2 FOR UPDATE").bind(A).bind(f.key.principal.as_uuid()).fetch_one(&mut *gate).await?;
    let store = f.store.clone();
    let target = f.key;
    let waiting = tokio::spawn(async move { store.read_account(proof, target, deadline()).await });
    crate::lock::waiting_backend(f, pid).await?;
    ensure!(
        f.store
            .authenticate_session(scope, secret(&other), deadline())
            .await?
            .account()
            == unrelated
    );
    clock.0.send_modify(|now| *now = cutoff.instant());
    gate.commit().await?;
    ensure!(matches!(waiting.await?, Err(AuthorityError::Rejected)));
    runtime.close().await;
    Ok(())
}

#[path = "borrowed.rs"]
mod borrowed;

async fn audit_failure(f: &Fixture, session: &rss_identity_postgres::IssuedSession) -> Result<()> {
    let scope = binding(f.key.tenant);
    let audit = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM rss_audit.records").fetch_one(&f.owner)
    };
    let before = audit().await?;
    sqlx::query("REVOKE EXECUTE ON FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) FROM identity_runtime").execute(&f.owner).await?;
    ensure!(matches!(
        f.store
            .refresh_session(scope, secret(session), deadline())
            .await,
        Err(AuthorityError::RolledBack(StorageFailure::PermissionDenied))
    ));
    ensure!(audit().await? == before);
    f.store
        .inspect_session(scope, secret(session), deadline())
        .await?;
    sqlx::query("GRANT EXECUTE ON FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) TO identity_runtime").execute(&f.owner).await?;
    Ok(())
}
