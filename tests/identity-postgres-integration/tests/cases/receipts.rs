use crate::support::*;
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::{AuthorityError, ProfileChange, ProfileOperationId};
use rss_request_context::Deadline;
use rss_transactional_messaging_postgres::PgTransactionFault;
use std::time::Duration;

fn change(id: ProfileOperationId) -> ProfileChange {
    ProfileChange {
        operation_id: id,
        expected_revision: 0,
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
    run(Integrity::Plain, None, async |f| {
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
                    .update_local_profile(actor, f.key, change(id), cutoff)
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
            .update_local_profile(f.actor().await?, f.key, change(id), deadline())
            .await?;
        ensure!((replay.operation_id, replay.revision) == (id, 1));
        ensure!(state(f, id).await? == (1, 1, audit + 1));
        Ok(())
    })
    .await
}
#[tokio::test]
async fn two_targets_contend_for_one_tenant_operation_id() -> Result<()> {
    run(Integrity::Plain, None, async |f| {
        let second = f
            .store
            .create_local_account(f.actor().await?, login("second"), password(), deadline())
            .await?
            .key();
        let id = ProfileOperationId::now();
        let (_, _, audit) = state(f, id).await?;
        let left = f.actor().await?;
        let right = f.actor().await?;
        let (a, b) = tokio::join!(
            f.store
                .update_local_profile(left, f.key, change(id), deadline()),
            f.store
                .update_local_profile(right, second, change(id), deadline())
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
        ensure!(state(f, id).await? == (1, 1, audit + 1));
        Ok(())
    })
    .await
}
