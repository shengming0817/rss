use crate::support::*;
use anyhow::{Result, ensure};
use rss_identity_core::step_up::StepUpContext;
use rss_identity_postgres::{
    AuthorityError, RegistrationAuthorization, RpGeneration, WebauthnAuthority,
};
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

#[tokio::test]
async fn concurrent_assertions_settle_a_single_challenge_and_grant() -> Result<()> {
    run(rss_audit_postgres::Integrity::Plain, None, exercise).await
}
async fn state(f: &Fixture, id: uuid::Uuid) -> Result<(i64, i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT version FROM identity_authority.webauthn_credentials WHERE principal_id=$1),(SELECT count(*) FROM identity_authority.webauthn_ceremonies WHERE id=$2),(SELECT count(*) FROM identity_authority.step_up_grants WHERE principal_id=$1),(SELECT count(*) FROM rss_audit.records WHERE tenant_id=$3::uuid)").bind(f.key.principal.as_uuid()).bind(id).bind(A).fetch_one(&f.owner).await?)
}
#[allow(
    clippy::cognitive_complexity,
    reason = "single real registration and concurrent authentication ceremony"
)]
async fn exercise(f: &Fixture) -> Result<()> {
    let origin = url::Url::parse("https://identity.example.test")?;
    let web = WebauthnAuthority::new(
        f.store.clone(),
        "identity.example.test".into(),
        origin.clone(),
    )?;
    let generation = RpGeneration::new(1)?;
    let mut key = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let reg = web
        .begin_registration(
            f.actor().await?,
            generation,
            "test key".into(),
            false,
            RegistrationAuthorization::First,
            deadline(),
        )
        .await?;
    let response = key.do_registration(origin.clone(), reg.options)?;
    web.finish_registration(f.actor().await?, generation, reg.id, response, deadline())
        .await?;
    let purpose =
        StepUpContext::new("fixture.change".into(), [3; 32]).map_err(anyhow::Error::msg)?;
    let auth = web
        .begin_authentication(f.actor().await?, generation, purpose, deadline())
        .await?;
    let answer = key.do_authentication(origin, auth.options)?;
    let (version, pending, grants, audit) = state(f, auth.id).await?;
    ensure!((pending, grants) == (1, 0));
    let left = f.actor().await?;
    let right = f.actor().await?;
    let (a, b) = tokio::join!(
        web.finish_authentication(left, generation, auth.id, answer.clone(), deadline()),
        web.finish_authentication(right, generation, auth.id, answer, deadline())
    );
    ensure!(matches!(
        (a, b),
        (Ok(_), Err(AuthorityError::Rejected)) | (Err(AuthorityError::Rejected), Ok(_))
    ));
    ensure!(state(f, auth.id).await? == (version + 1, 0, 1, audit + 1));
    Ok(())
}
