use crate::support::*;
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::{AuthorityError, ProfileChange, ProfileOperationId};
use rss_request_context::Deadline;
use rss_transactional_messaging_postgres::PgTransactionFault;
use std::time::Duration;

fn change(id: ProfileOperationId, revision: i64) -> ProfileChange {
    ProfileChange {
        operation_id: id,
        expected_revision: revision,
        value: None,
    }
}
async fn state(f: &Fixture, id: ProfileOperationId) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM identity_authority.profile_operations WHERE tenant_id=$1::uuid AND operation_id=$2),
       (SELECT coalesce(sum(revision),0)::bigint FROM identity_authority.local_profiles WHERE tenant_id=$1::uuid),
       (SELECT count(*) FROM rss_audit.records WHERE tenant_id=$1::uuid)").bind(A).bind(id.as_uuid()).fetch_one(&f.owner).await?)
}
#[tokio::test]
async fn unknown_commit_recovers_by_the_original_id() -> Result<()> {
    run(Integrity::Plain, None, recover).await
}

async fn recover(f: &Fixture) -> Result<()> {
    let id = ProfileOperationId::now();
    let reader = f.actor().await?;
    let (_, _, audit) = state(f, id).await?;
    for (fault, committed) in [
        (PgTransactionFault::CommitPending, false),
        (PgTransactionFault::CommitUnknownAfterAck, true),
    ] {
        let actor = f.actor().await?;
        f.runtime.inject_next_transaction_fault(fault);
        let cutoff = Deadline::from_timeout(&TestClock, Duration::from_secs(2))?;
        ensure!(matches!(
            f.store
                .update_local_profile(actor, f.key, change(id, 0), cutoff)
                .await,
            Err(AuthorityError::CommitUnknown(_))
        ));
        let receipt = f
            .store
            .local_profile_receipt(&reader, f.key, id, deadline())
            .await?;
        ensure!(receipt.map(|r| (r.operation_id, r.revision)) == committed.then_some((id, 1)));
        let n = i64::from(committed);
        ensure!(state(f, id).await? == (n, n, audit + n));
    }
    let replay = f
        .store
        .update_local_profile(f.actor().await?, f.key, change(id, 0), deadline())
        .await?;
    ensure!((replay.operation_id, replay.revision) == (id, 1));
    ensure!(state(f, id).await? == (1, 1, audit + 1));
    Ok(())
}
#[tokio::test]
async fn two_targets_contend_for_one_tenant_operation_id() -> Result<()> {
    run(Integrity::Plain, None, contend).await
}

#[allow(
    clippy::cognitive_complexity,
    reason = "observe one winning receipt across authorized actors, targets and payloads"
)]
async fn contend(f: &Fixture) -> Result<()> {
    let second = f
        .store
        .create_local_account(f.actor().await?, login("second"), password(), deadline())
        .await?
        .key();
    let (alternate, other) = second_manager(f, second).await?;
    let id = ProfileOperationId::now();
    let (_, _, audit) = state(f, id).await?;
    let left = f.actor().await?;
    let right = f.actor().await?;
    let (a, b) = tokio::join!(
        f.store
            .update_local_profile(left, f.key, change(id, 0), deadline()),
        f.store
            .update_local_profile(right, second, change(id, 0), deadline())
    );
    let (winner, loser) = match (a, b) {
        (Ok(_), Err(AuthorityError::OperationConflict)) => (f.key, second),
        (Err(AuthorityError::OperationConflict), Ok(_)) => (second, f.key),
        _ => anyhow::bail!("the tenant ID must have exactly one accepted target"),
    };
    let actor = f.actor().await?;
    ensure!(
        f.store
            .local_profile_receipt(&actor, winner, id, deadline())
            .await?
            .is_some()
    );
    ensure!(
        f.store
            .local_profile_receipt(&actor, loser, id, deadline())
            .await?
            .is_none()
    );
    ensure!(
        alternate
            .local_profile_receipt(&other, winner, id, deadline())
            .await?
            .is_none()
    );
    ensure!(matches!(
        alternate
            .update_local_profile(other, winner, change(id, 0), deadline())
            .await,
        Err(AuthorityError::OperationConflict)
    ));
    ensure!(matches!(
        f.store
            .update_local_profile(f.actor().await?, winner, change(id, 1), deadline())
            .await,
        Err(AuthorityError::OperationConflict)
    ));
    ensure!(state(f, id).await? == (1, 1, audit + 1));
    Ok(())
}

#[tokio::test]
async fn full_quota_reclaims_expired_receipts_only_on_commit() -> Result<()> {
    run(Integrity::Plain, None, quota).await
}
#[allow(
    clippy::cognitive_complexity,
    reason = "verify one receipt across rollback, reclamation and replay"
)]
async fn quota(f: &Fixture) -> Result<()> {
    let store = rss_identity_postgres::Authority::connect_runtime(
        f.runtime.clone(),
        f.kdf.clone(),
        f.config
            .clone()
            .with_profile_receipt_capacity(1_u32.try_into()?),
        binding(f.key.tenant),
        Manager::for_account(f.key),
        deadline(),
    )
    .await?;
    let old = ProfileOperationId::now();
    let (_, _, audit) = state(f, old).await?;
    store
        .update_local_profile(f.actor().await?, f.key, change(old, 0), deadline())
        .await?;
    ensure!(matches!(
        store
            .update_local_profile(
                f.actor().await?,
                f.key,
                change(ProfileOperationId::now(), 1),
                deadline()
            )
            .await,
        Err(AuthorityError::ProfileReceiptCapacityReached)
    ));
    ensure!(
        store
            .update_local_profile(f.actor().await?, f.key, change(old, 0), deadline())
            .await?
            .revision
            == 1
    );
    let accepted: i64 = sqlx::query_scalar(
        "SELECT accepted_at_ms FROM identity_authority.profile_operations WHERE operation_id=$1",
    )
    .bind(old.as_uuid())
    .fetch_one(&f.owner)
    .await?;
    let future = accepted + 86_400_000;
    sqlx::query("UPDATE identity_authority.tenant_state SET value=$2 WHERE tenant_id=$1::uuid AND kind='receipt_clock'").bind(A).bind(future).execute(&f.owner).await?;
    let ts = uuid::Timestamp::from_unix(
        uuid::NoContext,
        (future / 1000).try_into()?,
        ((future % 1000) * 1_000_000).try_into()?,
    );
    let new = uuid::Uuid::new_v7(ts).try_into()?;
    ensure!(matches!(
        store
            .local_profile_receipt(&f.actor().await?, f.key, old, deadline())
            .await,
        Err(AuthorityError::ProfileOperationExpired)
    ));
    let progress = || {
        sqlx::query_scalar::<_,i64>("SELECT reclaimed_through FROM identity_authority.local_profiles WHERE tenant_id=$1::uuid AND principal_id=$2").bind(A).bind(f.key.principal.as_uuid()).fetch_one(&f.owner)
    };
    sqlx::query("REVOKE EXECUTE ON FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) FROM identity_runtime").execute(&f.owner).await?;
    ensure!(matches!(
        store
            .update_local_profile(f.actor().await?, f.key, change(new, 1), deadline())
            .await,
        Err(AuthorityError::RolledBack(
            rss_identity_postgres::StorageFailure::PermissionDenied
        ))
    ));
    ensure!(
        state(f, old).await? == (1, 1, audit + 1)
            && state(f, new).await?.0 == 0
            && progress().await? == 0
    );
    sqlx::query("GRANT EXECUTE ON FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) TO identity_runtime").execute(&f.owner).await?;
    ensure!(
        store
            .update_local_profile(f.actor().await?, f.key, change(new, 1), deadline())
            .await?
            .revision
            == 2
    );
    ensure!(matches!(
        store
            .update_local_profile(f.actor().await?, f.key, change(old, 2), deadline())
            .await,
        Err(AuthorityError::ProfileOperationExpired)
    ));
    ensure!(
        state(f, old).await?.0 == 0
            && state(f, new).await? == (1, 2, audit + 2)
            && progress().await? == 1
    );
    Ok(())
}

async fn second_manager(
    f: &Fixture,
    second: rss_identity_core::account::AccountKey,
) -> Result<(
    rss_identity_postgres::Authority,
    rss_identity_postgres::AuthenticatedSession,
)> {
    let scope = binding(f.key.tenant);
    let alternate = rss_identity_postgres::Authority::connect_runtime(
        f.runtime.clone(),
        f.kdf.clone(),
        f.config.clone(),
        scope,
        Manager::for_account(second),
        deadline(),
    )
    .await?;
    let issued = alternate
        .login_local(
            scope,
            login("second"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let other = alternate
        .inspect_session(scope, secret(&issued), deadline())
        .await?;
    Ok((alternate, other))
}

#[tokio::test]
async fn receipt_clock_lock_rechecks_expiry_before_persisting_the_floor() -> Result<()> {
    run(Integrity::Plain, None, receipt_wait).await
}
async fn receipt_wait(f: &Fixture) -> Result<()> {
    let (clock, runtime, issuer) = crate::lock::ProofClock::issuer(f).await?;
    let (cutoff, proof) = clock.proof(f, &issuer).await?;
    let stale = uuid::Uuid::new_v7(uuid::Timestamp::from_unix(uuid::NoContext, 1, 0)).try_into()?;
    let floor = || {
        sqlx::query_scalar::<_,i64>("SELECT value FROM identity_authority.tenant_state WHERE tenant_id=$1::uuid AND kind='receipt_clock'").bind(A).fetch_one(&f.owner)
    };
    let before = floor().await?;
    let mut gate = f.owner.begin().await?;
    let pid=sqlx::query_scalar("SELECT pg_backend_pid() FROM identity_authority.tenant_state WHERE tenant_id=$1::uuid AND kind='receipt_clock' FOR UPDATE").bind(A).fetch_one(&mut *gate).await?;
    let budget = Deadline::from_timeout(&clock, Duration::from_secs(90))?;
    let (result, ()) = tokio::try_join!(
        async {
            anyhow::Ok(
                issuer
                    .local_profile_receipt(&proof, f.key, stale, budget)
                    .await,
            )
        },
        async {
            crate::lock::waiting_backend(f, pid).await?;
            clock.advance_to(cutoff);
            gate.commit().await?;
            anyhow::Ok(())
        }
    )?;
    ensure!(matches!(result, Err(AuthorityError::Rejected)) && floor().await? == before);
    ensure!(
        matches!(
            f.store
                .local_profile_receipt(&f.actor().await?, f.key, stale, deadline())
                .await,
            Err(AuthorityError::ProfileOperationExpired)
        ) && floor().await? > before
    );
    runtime.close().await;
    Ok(())
}
