use crate::{service_login, support::*, upstream::*};
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_core::step_up::StepUpContext;
use rss_identity_postgres::{FederatedOutcome, LoginRequest};
use sqlx::Connection;
#[tokio::test]
async fn one_callback_wins_and_host_rollback_preserves_the_bound_grant() -> Result<()> {
    let gate = std::sync::Arc::new(ExchangeGate::default());
    run(
        Integrity::Plain,
        Some(ScriptedOidc::with_gate(true, Some(gate.clone()))),
        async |f| exercise(f, &gate).await,
    )
    .await
}

async fn exercise(f: &Fixture, gate: &ExchangeGate) -> Result<()> {
    let s = service(f);
    let p = enabled(f, &s).await?;
    let state_token = begin(f, &s, &p).await?;
    let duplicate = state_token.clone();
    let (first, ()) = tokio::join!(finish(&s, state_token, "alice"), async {
        gate.entered.notified().await;
        let second = finish(&s, duplicate, "alice").await;
        gate.release.notify_one();
        assert!(matches!(
            second,
            Err(rss_identity_postgres::AuthorityError::Rejected)
        ));
        assert_eq!(gate.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    });
    let session = issued(first?);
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

#[allow(
    clippy::cognitive_complexity,
    reason = "verify purpose, digest and replay across the same grant lifetime"
)]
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
    let other_digest =
        StepUpContext::new("fixture.change".into(), [8; 32]).map_err(anyhow::Error::msg)?;
    let mut c = service_login::connect(f, RUNTIME).await?;
    for (purpose, commit, accepted, effects) in [
        (&wrong, false, false, 0_i64),
        (&other_digest, false, false, 0),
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
        if accepted {
            result?;
            sqlx::query("INSERT INTO public.host_effect VALUES(1)")
                .execute(&mut *tx)
                .await?;
        } else {
            ensure!(
                matches!(result, Err(e) if e.kind()==rss_transactional_messaging::error::MessagingErrorKind::Conflict)
            );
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

#[path = "webauthn.rs"]
mod webauthn;
