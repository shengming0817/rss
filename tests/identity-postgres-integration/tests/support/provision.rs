use crate::support::*;
use anyhow::{Result, ensure};
use rss_identity_postgres::{
    AccountProvisioner, AuthorityProfile, ProvisioningError, grant_profile,
};
use rss_request_context::TenantId;
use rss_transactional_messaging_postgres::PgError;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Commit,
    Rollback,
    AuditDenied,
}

async fn persisted(f: &Fixture) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM identity_authority.accounts WHERE tenant_id=$1::uuid),
      (SELECT count(*) FROM public.host_marker), (SELECT count(*) FROM rss_audit.records WHERE tenant_id=$1::uuid)")
        .bind(B).fetch_one(&f.owner).await?)
}

#[allow(
    clippy::cognitive_complexity,
    reason = "compare externally visible outcomes for the same host transaction"
)]
pub async fn settlement(f: &Fixture) -> Result<()> {
    let mut c = f.owner.acquire().await?;
    sqlx::raw_sql("CREATE ROLE provisioner LOGIN PASSWORD 'fixture-only'; CREATE TABLE public.host_marker(id integer); GRANT INSERT ON public.host_marker TO provisioner").execute(&mut *c).await?;
    grant_profile(&mut c, "provisioner", AuthorityProfile::Provisioning).await?;
    #[cfg(feature = "ledger")]
    let ledger: bool = sqlx::query_scalar("SELECT to_regnamespace('rss_ledger') IS NOT NULL")
        .fetch_one(&mut *c)
        .await?;
    #[cfg(feature = "ledger")]
    if ledger {
        grant_ledger(&mut c, "provisioner").await?;
    }
    drop(c);
    let runtime = f.runtime_as("provisioner").await?;
    let service = Arc::new(
        AccountProvisioner::connect(
            runtime.clone(),
            f.kdf.clone(),
            f.config.clone(),
            binding(f.key.tenant),
            f.key.tenant,
            f.policy.clone(),
            deadline(),
        )
        .await?,
    );
    let actor = Arc::new(f.actor().await?);
    let target = TenantId::parse(B)?;
    ensure!(persisted(f).await? == (0, 0, 0));
    for mode in [Outcome::Rollback, Outcome::Commit, Outcome::AuditDenied] {
        if mode == Outcome::AuditDenied {
            sqlx::query("REVOKE EXECUTE ON FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) FROM provisioner").execute(&f.owner).await?;
            #[cfg(feature = "ledger")]
            if ledger {
                sqlx::query("REVOKE EXECUTE ON FUNCTION rss_ledger.insert_entries(uuid,text,text,smallint,text[],bigint[],bytea[],bytea[],bytea[]) FROM provisioner").execute(&f.owner).await?;
            }
        }
        let name = if mode == Outcome::AuditDenied {
            "after-commit"
        } else {
            "work-account"
        };
        let prepared = service
            .prepare_local_account(login(name), password(), deadline())
            .await?;
        let service = service.clone();
        let actor = actor.clone();
        let outcome = runtime
            .local_tx_until(binding(target), deadline(), move |tx| {
                Box::pin(async move {
                    tx.with_connection(|c| {
                        Box::pin(async move {
                            sqlx::query("INSERT INTO public.host_marker VALUES(1)")
                                .execute(c)
                                .await?;
                            Ok(())
                        })
                    })
                    .await?;
                    service
                        .create_local_account_in(tx, actor, prepared)
                        .await
                        .map_err(|e| match e {
                            ProvisioningError::Storage(e) => e,
                            other => PgError::from(sqlx::Error::Protocol(other.to_string())),
                        })?;
                    if mode == Outcome::Rollback {
                        return Err(PgError::ResourceBusy);
                    }
                    Ok(())
                })
            })
            .await;
        let expected = outcome.fold(
            |()| mode == Outcome::Commit,
            |_| false,
            |e| match mode {
                Outcome::Rollback => matches!(e, PgError::ResourceBusy),
                Outcome::AuditDenied => matches!(e, PgError::PermissionDenied(_)),
                Outcome::Commit => false,
            },
            |_| false,
            |_| false,
            |_| false,
        );
        ensure!(expected, "unexpected provisioning settlement for {mode:?}");
        let n = i64::from(mode != Outcome::Rollback);
        ensure!(
            persisted(f).await? == (n, n, n),
            "account, marker or audit diverged for {mode:?}"
        );
        #[cfg(feature = "ledger")]
        if ledger {
            let (entries,head,linked):(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM rss_ledger.entries WHERE tenant_id=$1::uuid),(SELECT count(*) FROM rss_ledger.heads h JOIN rss_ledger.entries e USING(tenant_id,chain_id,seq,tag) WHERE h.tenant_id=$1::uuid),(SELECT count(ledger_sequence) FROM rss_audit.records WHERE tenant_id=$1::uuid)").bind(B).fetch_one(&f.owner).await?;
            ensure!(
                (entries, head, linked) == (n, n, n),
                "Ledger settlement for {mode:?}: {entries}/{head}/{linked}"
            );
        }
    }
    runtime.close().await;
    Ok(())
}
