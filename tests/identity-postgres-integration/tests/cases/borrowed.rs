//! The row locks acquired on ordinary host credentials live through its transaction.
use crate::{lock::waiting_backend, service_login, support::*};
use anyhow::{Result, ensure};
use rss_identity_postgres::{AuthenticatedSession, AuthorityError, IssuedSession};
use sqlx::Connection;
#[tokio::test]
async fn borrowed_admission_and_revocation_serialize_until_owner_settlement() -> Result<()> {
    run(rss_audit_postgres::Integrity::Plain, None, exercise).await
}
async fn proofs(
    f: &Fixture,
) -> Result<(IssuedSession, AuthenticatedSession, AuthenticatedSession)> {
    let scope = binding(f.key.tenant);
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
    let actor = f
        .store
        .inspect_session(scope, secret(&issued), deadline())
        .await?;
    let revoker = f
        .store
        .inspect_session(scope, secret(&issued), deadline())
        .await?;
    Ok((issued, actor, revoker))
}
async fn exercise(f: &Fixture) -> Result<()> {
    sqlx::raw_sql("CREATE TABLE public.host_effect(value integer); GRANT INSERT ON public.host_effect TO identity_runtime").execute(&f.owner).await?;
    for settlement in ["rollback", "disconnect", "commit"] {
        host_first(f, settlement).await?;
    }
    revoke_first(f).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.host_effect")
        .fetch_one(&f.owner)
        .await?;
    ensure!(count == 1);
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "observe a single interleaving before and after host settlement"
)]
async fn host_first(f: &Fixture, settlement: &str) -> Result<()> {
    let (issued, actor, revoker) = proofs(f).await?;
    let mut c = service_login::connect(f, RUNTIME).await?;
    let mut tx = c.begin().await?;
    service_login::fence(&mut tx, f.key.tenant).await?;
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await?;
    f.store
        .recheck_authenticated_session_on(&mut tx, &actor)
        .await?;
    sqlx::query("INSERT INTO public.host_effect VALUES(1)")
        .execute(&mut *tx)
        .await?;
    let revoke = f.store.revoke_current_session(revoker, deadline());
    tokio::pin!(revoke);
    tokio::select! {
        outcome=&mut revoke=>anyhow::bail!("revoke settled while host still held admission: {outcome:?}"),
        observed=waiting_backend(f,pid)=>{observed?;}
    }
    match settlement {
        "commit" => tx.commit().await?,
        "rollback" => tx.rollback().await?,
        _ => {
            drop(tx);
            drop(c);
        }
    }
    revoke.await?;
    ensure!(matches!(
        f.store
            .inspect_session(binding(f.key.tenant), secret(&issued), deadline())
            .await,
        Err(AuthorityError::Rejected)
    ));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.host_effect")
        .fetch_one(&f.owner)
        .await?;
    ensure!(count == i64::from(settlement == "commit"));
    Ok(())
}
async fn revoke_first(f: &Fixture) -> Result<()> {
    let (_, actor, revoker) = proofs(f).await?;
    sqlx::raw_sql("CREATE FUNCTION public.pause_revoke() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(3459,1); RETURN NEW; END $$; CREATE TRIGGER pause_revoke AFTER UPDATE OF revoked_at ON identity_authority.sessions FOR EACH ROW EXECUTE FUNCTION public.pause_revoke()").execute(&f.owner).await?;
    let mut gate = f.owner.begin().await?;
    let pid = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock(3459,1)")
        .fetch_one(&mut *gate)
        .await?;
    tokio::try_join!(
        async {
            f.store.revoke_current_session(revoker, deadline()).await?;
            anyhow::Ok(())
        },
        async {
            let writer = waiting_backend(f, pid).await?;
            let mut c = service_login::connect(f, RUNTIME).await?;
            let mut tx = c.begin().await?;
            service_login::fence(&mut tx, f.key.tenant).await?;
            let (result, ()) = tokio::try_join!(
                async {
                    anyhow::Ok(
                        f.store
                            .recheck_authenticated_session_on(&mut tx, &actor)
                            .await,
                    )
                },
                async {
                    waiting_backend(f, writer).await?;
                    gate.commit().await?;
                    anyhow::Ok(())
                }
            )?;
            ensure!(
                matches!(result,Err(e) if e.kind()==rss_transactional_messaging::error::MessagingErrorKind::Conflict)
            );
            tx.rollback().await?;
            anyhow::Ok(())
        }
    )?;
    Ok(())
}
