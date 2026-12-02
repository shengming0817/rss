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
    PolicyDenied,
}

struct ProvisionPolicy {
    source: rss_identity_core::account::AccountKey,
    target: TenantId,
}
impl rss_identity_postgres::ManagementPolicy for ProvisionPolicy {
    fn authorize<'a>(
        &'a self,
        ctx: &'a rss_identity_postgres::ManagementContext<'a>,
        c: &'a mut sqlx::PgConnection,
    ) -> futures::future::BoxFuture<
        'a,
        Result<
            rss_identity_postgres::ReauthenticationRequirement,
            rss_identity_postgres::ManagementDenied,
        >,
    > {
        use rss_identity_postgres::{
            ManagementDenied, ManagementOperation, ReauthenticationRequirement,
        };
        Box::pin(async move {
            let rows: (String,bool)=sqlx::query_as("SELECT current_setting('rss.tenant_id'),current_setting('fixture.provision_allowed',true)='yes'").fetch_one(c).await.map_err(|_|ManagementDenied)?;
            if rows != (self.source.tenant.to_string(), true)
                || ctx.actor() != self.source
                || ctx.operation() != ManagementOperation::ProvisionAccount(self.target)
            {
                return Err(ManagementDenied);
            }
            Ok(ReauthenticationRequirement::None)
        })
    }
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
            Arc::new(ProvisionPolicy {
                source: f.key,
                target: TenantId::parse(B)?,
            }),
            deadline(),
        )
        .await?,
    );
    let actor = Arc::new(f.actor().await?);
    let target = TenantId::parse(B)?;
    ensure!(persisted(f).await? == (0, 0, 0));
    for mode in [
        Outcome::PolicyDenied,
        Outcome::Rollback,
        Outcome::Commit,
        Outcome::AuditDenied,
    ] {
        if mode == Outcome::AuditDenied {
            sqlx::query("REVOKE EXECUTE ON FUNCTION rss_audit.append_batch(uuid,text[],text[],bigint[],bytea[],bigint[]) FROM provisioner").execute(&f.owner).await?;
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
                    tx.with_connection(move |c| {
                        Box::pin(async move {
                            sqlx::query("SELECT set_config('fixture.provision_allowed',$1,true)")
                                .bind(if mode == Outcome::PolicyDenied {
                                    "no"
                                } else {
                                    "yes"
                                })
                                .execute(&mut *c)
                                .await?;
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
                            ProvisioningError::Rule(
                                rss_identity_core::account::AccountRuleError::InsufficientPrivilege,
                            ) if mode == Outcome::PolicyDenied => PgError::ResourceBusy,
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
                Outcome::PolicyDenied | Outcome::Rollback => matches!(e, PgError::ResourceBusy),
                Outcome::AuditDenied => matches!(e, PgError::PermissionDenied(_)),
                Outcome::Commit => false,
            },
            |_| false,
            |_| false,
            |_| false,
        );
        ensure!(expected, "unexpected provisioning settlement for {mode:?}");
        let n = i64::from(matches!(mode, Outcome::Commit | Outcome::AuditDenied));
        ensure!(
            persisted(f).await? == (n, n, n),
            "account, marker or audit diverged for {mode:?}"
        );
        #[cfg(feature = "ledger")]
        if ledger {
            let (entries,head,linked):(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM rss_ledger.entries WHERE tenant_id=$1::uuid),(SELECT count(*) FROM rss_ledger.heads h JOIN rss_ledger.entries e USING(tenant_id,chain_id,seq,tag) WHERE h.tenant_id=$1::uuid),(SELECT count(*) FROM rss_audit.records r JOIN rss_ledger.entries e ON r.tenant_id=e.tenant_id AND r.ledger_sequence=e.seq AND r.canonical=e.payload WHERE r.tenant_id=$1::uuid)").bind(B).fetch_one(&f.owner).await?;
            ensure!(
                (entries, head, linked) == (n, n, n),
                "Ledger settlement for {mode:?}: {entries}/{head}/{linked}"
            );
        }
    }
    runtime.close().await;
    Ok(())
}
