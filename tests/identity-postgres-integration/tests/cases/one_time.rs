use crate::{service_login, support::*, upstream::*};
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_core::step_up::StepUpContext;
use rss_identity_postgres::{FederatedOutcome, LoginRequest};
use sqlx::Connection;
#[tokio::test]
async fn one_callback_wins_and_host_rollback_preserves_the_bound_grant() -> Result<()> {
    run(Integrity::Plain, Some(ScriptedOidc::new(true)), exercise).await
}

async fn exercise(f: &Fixture) -> Result<()> {
    let s = service(f);
    let p = enabled(f, &s).await?;
    let state_token = begin(f, &s, &p).await?;
    let (a, b) = tokio::join!(
        finish(&s, state_token.clone(), "alice"),
        finish(&s, state_token, "alice")
    );
    ensure!(a.is_ok() != b.is_ok());
    let session = issued(a.or(b)?);
    let scope = binding(f.key.tenant);
    let proof = f
        .store
        .inspect_session(scope, secret(&session), deadline())
        .await?;
    let context =
        StepUpContext::new("fixture.change".into(), [7; 32]).map_err(anyhow::Error::msg)?;
    let request = LoginRequest {
        binding: scope,
        provider: p.id,
        browser: BROWSER.into(),
        target: "home".into(),
        replacement: Some(proof),
        source: source(),
    };
    let token = state(
        s.begin_step_up(request, context.clone(), deadline())
            .await?,
    );
    let outcome = s
        .complete(
            token,
            BROWSER.into(),
            zeroize::Zeroizing::new("alice".into()),
            "https://idp.example.test".into(),
            Some(secret(&session)),
            deadline(),
        )
        .await?;
    let FederatedOutcome::StepUp { grant, .. } = outcome else {
        anyhow::bail!("expected step-up grant")
    };
    consume_in_host_transaction(f, &session, &context, grant.expose()).await
}

async fn consume_in_host_transaction(
    f: &Fixture,
    session: &rss_identity_postgres::IssuedSession,
    context: &StepUpContext,
    grant: &str,
) -> Result<()> {
    let scope = binding(f.key.tenant);
    sqlx::raw_sql("CREATE TABLE public.host_effect(value integer); GRANT INSERT ON public.host_effect TO identity_runtime").execute(&f.owner).await?;
    let proof = f
        .store
        .inspect_session(scope, secret(session), deadline())
        .await?;
    let wrong = StepUpContext::new("fixture.other".into(), [7; 32]).map_err(anyhow::Error::msg)?;
    let mut c = service_login::connect(f, RUNTIME).await?;
    for (purpose, commit, accepted, effects) in [
        (&wrong, false, false, 0_i64),
        (context, false, true, 0),
        (context, true, true, 1),
        (context, false, false, 1),
    ] {
        let mut tx = c.begin().await?;
        service_login::fence(&mut tx, f.key.tenant).await?;
        f.store
            .recheck_authenticated_session_on(&mut tx, &proof)
            .await?;
        let result = f
            .store
            .consume_step_up_on(&mut tx, &proof, purpose, grant)
            .await;
        ensure!(result.is_ok() == accepted);
        if accepted {
            sqlx::query("INSERT INTO public.host_effect VALUES(1)")
                .execute(&mut *tx)
                .await?;
        }
        if commit {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.host_effect")
            .fetch_one(&f.owner)
            .await?;
        ensure!(count == effects);
    }
    Ok(())
}
