use crate::{federation_support::*, support::*};
use rss_identity_core::federation::ProviderView;
use rss_identity_postgres::personnel_facts::{PersonnelField, read_personnel_facts_on};
use rss_identity_postgres::*;
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;
#[allow(clippy::unwrap_used, reason = "test fixture")]
async fn step_begin(
    f: &Fixture,
    s: &Federation,
    p: &ProviderView,
    session: &IssuedSession,
) -> anyhow::Result<String> {
    f.reset_attempts().await?;
    Ok(state(
        s.begin_step_up(
            LoginRequest {
                binding: crate::support::binding(f.key.tenant),
                provider: p.id,
                browser: BROWSER.into(),
                target: "home".into(),
                replacement: Some(
                    f.store
                        .inspect_session(
                            crate::support::binding(f.key.tenant),
                            secret(session),
                            deadline(),
                        )
                        .await?,
                ),
                source: source(),
            },
            rss_identity_core::step_up::StepUpContext::new("test.operation".into(), [7; 32])
                .unwrap(),
            deadline(),
        )
        .await?,
    ))
}

async fn step_finish(
    s: &Federation,
    token: String,
    session: &IssuedSession,
    subject: &str,
) -> Result<FederatedOutcome, AuthorityError> {
    s.complete(
        token,
        BROWSER.into(),
        Zeroizing::new(subject.into()),
        "https://idp.example.test".into(),
        Some(secret(session)),
        deadline(),
    )
    .await
}

#[allow(clippy::unwrap_used, reason = "test fixture")]
#[allow(
    clippy::cognitive_complexity,
    reason = "test fixture and ordered assertions"
)]
pub async fn step_up(f: &Fixture) -> anyhow::Result<()> {
    use rss_identity_core::assurance::Assurance;
    let upstream = &f.oidc;
    let s = service(f);
    let p = enabled(f, &s).await?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&f.owner)
            .await?;
    *upstream.assurance.lock().unwrap() = Some(Assurance::new(
        Some(now),
        rss_identity_core::assurance::Acr::Mfa,
        vec![],
    )?);
    let old = issued(finish(&s, begin(f, &s, &p).await?, "alice").await?);
    let token = step_begin(f, &s, &p, &old).await?;
    let charged = super::capacity::occupied(f, A, "oidc_capacity").await?;
    let FederatedOutcome::StepUp { grant, .. } =
        step_finish(&s, token.clone(), &old, "alice").await?
    else {
        anyhow::bail!("expected operation proof")
    };
    assert_eq!(
        super::capacity::occupied(f, A, "oidc_capacity").await?,
        charged - 1
    );
    assert!(step_finish(&s, token, &old, "alice").await.is_err());
    let proof = f
        .store
        .inspect_session(
            crate::support::binding(f.key.tenant),
            secret(&old),
            deadline(),
        )
        .await?;
    let context =
        rss_identity_core::step_up::StepUpContext::new("test.operation".into(), [7; 32]).unwrap();
    let withdrawn = withdrawn_authority(f).await?;
    denied_after_replacement(f, &withdrawn, &old, &proof, &context, grant.expose()).await?;
    let mut tx = f.owner.begin().await?;
    crate::support::fence(&mut tx, crate::support::binding(f.key.tenant)).await?;
    sqlx::query("SET LOCAL ROLE identity_runtime")
        .execute(&mut *tx)
        .await?;
    f.store
        .consume_step_up_on(&mut tx, &proof, &context, grant.expose())
        .await?;
    tx.commit().await?;
    let mut replay = f.owner.begin().await?;
    crate::support::fence(&mut replay, binding(f.key.tenant)).await?;
    sqlx::query("SET LOCAL ROLE identity_runtime")
        .execute(&mut *replay)
        .await?;
    assert!(
        f.store
            .consume_step_up_on(&mut replay, &proof, &context, grant.expose())
            .await
            .is_err()
    );
    replay.rollback().await?;
    Ok(())
}
pub async fn credential_maintenance(f: &Fixture) -> anyhow::Result<()> {
    enabled(f, &service(f)).await?;
    let tenant = f.key.tenant;
    let missing = CredentialKeys::new("next".into(), vec![("next".into(), [2; 32])])?;
    let wrong = CredentialKeys::new("fixture".into(), vec![("fixture".into(), [2; 32])])?;
    let correct = credential_keys();
    let unavailable = CredentialMaintenanceError::Authority(AuthorityError::Unavailable);

    let mut tx = f.owner.begin().await?;
    fence(&mut tx, binding(tenant)).await?;
    assert_eq!(
        correct
            .reencrypt_tenant(&mut tx, f.instance, tenant)
            .await?,
        1
    );
    assert_eq!(
        missing.reencrypt_tenant(&mut tx, f.instance, tenant).await,
        Err(CredentialMaintenanceError::MissingKey)
    );
    assert_eq!(
        wrong.reencrypt_tenant(&mut tx, f.instance, tenant).await,
        Err(unavailable)
    );

    tx.rollback().await?;
    credential_query_failure(f).await
}

async fn credential_query_failure(f: &Fixture) -> anyhow::Result<()> {
    let tenant = f.key.tenant;
    let correct = credential_keys();
    let mut tx = f.owner.begin().await?;
    fence(&mut tx, binding(tenant)).await?;
    sqlx::query(
        "ALTER TABLE identity_authority.provider_credentials RENAME TO unavailable_credentials",
    )
    .execute(&mut *tx)
    .await?;
    assert_eq!(
        correct.reencrypt_tenant(&mut tx, f.instance, tenant).await,
        Err(CredentialMaintenanceError::Authority(
            AuthorityError::Unavailable
        ))
    );
    tx.rollback().await?;

    let mut restored = f.owner.begin().await?;
    fence(&mut restored, binding(tenant)).await?;
    assert_eq!(
        correct
            .reencrypt_tenant(&mut restored, f.instance, tenant)
            .await?,
        1
    );
    restored.rollback().await?;
    Ok(())
}

pub async fn state_once(f: &Fixture) -> anyhow::Result<()> {
    let upstream = &f.oidc;
    let s = service(f);
    let p = enabled(f, &s).await?;
    probe_audit(f, &s, &p).await?;
    let token = begin(f, &s, &p).await?;
    assert!(
        s.complete(
            token.clone(),
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
            Zeroizing::new("alice".into()),
            "https://idp.example.test".into(),
            None,
            deadline()
        )
        .await
        .is_err()
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
    let moved = service_at(f, "https://identity.example.test/new/callback");
    assert!(begin(f, &moved, &p).await.is_err());
    let restarted = service(f);
    let (a, b) = tokio::join!(
        finish(&s, token.clone(), "alice"),
        finish(&restarted, token.clone(), "alice")
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
    assert!(finish(&s, token, "alice").await.is_err());
    Ok(())
}

#[allow(clippy::unwrap_used, reason = "isolated provider fixture")]
async fn probe_audit(f: &Fixture, s: &Federation, p: &ProviderView) -> anyhow::Result<()> {
    use rss_identity_core::federation::{FederationError, ProviderReason, ProviderStage};
    for error in [
        FederationError::Unavailable,
        FederationError::provider(ProviderStage::Jwks, ProviderReason::Timeout),
    ] {
        let actor = actor(f).await?;
        let before = f.events().await?;
        *f.oidc.probe_error.lock().unwrap() = Some(error);
        assert!(matches!(s.test_provider(actor, p.id, deadline()).await,
            Err(AuthorityError::Federation(actual)) if actual == error));
        assert_eq!(f.events().await?, before + 1);
        let bytes: Vec<u8> = sqlx::query_scalar("SELECT canonical FROM rss_audit.records WHERE tenant_id=$1::uuid ORDER BY position DESC LIMIT 1")
            .bind(f.key.tenant.to_string()).fetch_one(&f.owner).await?;
        let record = rss_audit_core::decode_untrusted(&bytes)?;
        assert_eq!(
            record.event().facts().action().as_str(),
            "identity.federation.provider_test_failed"
        );
        let payload: serde_json::Value =
            serde_json::from_slice(record.event().context().payload().as_bytes())?;
        assert_eq!(
            payload.get("diagnostic").cloned(),
            error.diagnostic().map(|d| serde_json::json!(d))
        );
    }
    *f.oidc.probe_error.lock().unwrap() = None;
    Ok(())
}

#[allow(clippy::unwrap_used, reason = "isolated PG fixtures")]
async fn withdrawn_authority(f: &Fixture) -> anyhow::Result<Authority> {
    let kdf = rss_identity_core::account::PasswordKdf::new(
        std::num::NonZeroUsize::MIN,
        std::num::NonZeroU64::new(128 * 1024 * 1024).unwrap(),
    )?;
    Ok(Authority::connect_runtime(
        f.runtime.clone(),
        std::sync::Arc::new(kdf),
        f.config().with_oidc(ScriptedOidc::new(false)),
        binding(f.key.tenant),
        f.policy.clone(),
        deadline(),
    )
    .await?)
}
#[allow(
    clippy::unwrap_used,
    clippy::cognitive_complexity,
    reason = "ordered trust replacement assertions"
)]
async fn denied_after_replacement(
    f: &Fixture,
    withdrawn: &Authority,
    session: &IssuedSession,
    proof: &AuthenticatedSession,
    context: &rss_identity_core::step_up::StepUpContext,
    grant: &str,
) -> anyhow::Result<()> {
    let scope = binding(f.key.tenant);
    f.policy.managers.write().unwrap().push(proof.account());
    *f.policy.recent.write().unwrap() =
        ReauthenticationRequirement::RecentMfa(std::time::Duration::from_secs(300));
    let actor = f
        .store
        .inspect_session(scope, secret(session), deadline())
        .await?;
    f.store
        .create_local_account(actor, login("before-withdrawal"), password(), deadline())
        .await?;
    let retained = f
        .store
        .inspect_session(scope, secret(session), deadline())
        .await?;
    assert!(
        withdrawn
            .create_local_account(retained, login("after-withdrawal"), password(), deadline())
            .await
            .is_err()
    );
    assert!(
        withdrawn
            .inspect_session(scope, secret(session), deadline())
            .await
            .is_err()
    );
    let mut denied = f.owner.begin().await?;
    crate::support::fence(&mut denied, scope).await?;
    sqlx::query("SET LOCAL ROLE identity_runtime")
        .execute(&mut *denied)
        .await?;
    assert!(
        withdrawn
            .consume_step_up_on(&mut denied, proof, context, grant)
            .await
            .is_err()
    );
    denied.rollback().await?;
    *f.policy.recent.write().unwrap() = ReauthenticationRequirement::None;
    f.policy
        .managers
        .write()
        .unwrap()
        .retain(|key| *key != proof.account());
    Ok(())
}

async fn reference_visible(
    authority: &Authority,
    f: &Fixture,
    id: uuid::Uuid,
) -> anyhow::Result<bool> {
    use sqlx::{Arguments, Row};
    let mut args = sqlx::postgres::PgArguments::default();
    args.add(id).map_err(anyhow::Error::from_boxed)?;
    Ok(authority.with_session_references_read(binding(f.key.tenant), deadline(), move |mut read| Box::pin(async move {
        let rows = read.query("SELECT EXISTS(SELECT FROM identity_session_references WHERE session_id=$1) AS visible", args, 1).await?;
        rows[0].try_get("visible").map_err(|_|AuthorityError::Unavailable)
    })).await?)
}

pub(super) async fn link_fixture(
    f: &Fixture,
    p: &ProviderView,
    subject: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO identity_authority.external_identities VALUES ($1::uuid,$2,$3,$4::uuid,$5,$6)",
    )
    .bind(f.key.tenant.to_string())
    .bind(uuid::Uuid::new_v4())
    .bind(f.key.principal.as_uuid())
    .bind(p.id.to_string())
    .bind(p.settings.issuer().as_str())
    .bind(format!("oidc:{subject}"))
    .execute(&f.owner)
    .await?;
    Ok(())
}
/// Put a real OIDC session at the start of the first candidate window.
async fn first_oidc_session(
    f: &Fixture,
    s: &Federation,
    p: &ProviderView,
) -> anyhow::Result<IssuedSession> {
    link_fixture(f, p, "manager").await?;
    let oidc = issued(finish(s, begin(f, s, p).await?, "manager").await?);
    let first = uuid::Uuid::from_u128(1);
    sqlx::query("UPDATE identity_authority.sessions SET session_id=$2 WHERE session_id=$1")
        .bind(oidc.view().id.as_uuid())
        .bind(first)
        .execute(&f.owner)
        .await?;
    Ok(oidc)
}

#[allow(
    clippy::unwrap_used,
    clippy::cognitive_complexity,
    reason = "ordered login, renewal and personnel assertions in the existing PG fixture"
)]
async fn login_observations(f: &Fixture) -> anyhow::Result<()> {
    use rss_identity_core::{
        department::{DepartmentSnapshot, DepartmentSnapshotClaim, UpstreamDepartmentSnapshot},
        groups::UpstreamGroups,
    };
    let scope = binding(f.key.tenant);
    let service = service(f);
    let mut settings = settings().input();
    settings.claims.department_snapshot =
        Some(DepartmentSnapshotClaim::new("organization".into())?);
    let provider = enabled_settings(f, &service, settings.try_into()?).await?;
    let tree: DepartmentSnapshot = serde_json::from_value(
        serde_json::json!({"version":1,"sourceRevision":"one","nodes":[{"id":"engineering","displayName":"Engineering","parentId":null}],"memberships":["engineering"]}),
    )?;
    *f.oidc.department.lock().unwrap() = UpstreamDepartmentSnapshot::Present(tree.clone());
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&f.owner)
            .await?;
    *f.oidc.issued_at.lock().unwrap() = Some(now - 900);
    let first = issued(
        finish(
            &service,
            begin(f, &service, &provider).await?,
            "observations",
        )
        .await?,
    );
    let current = f
        .store
        .inspect_session(scope, secret(&first), deadline())
        .await?;
    let reference = current.reference()?;
    assert_login_observations(&current, false)?;
    assert_personnel_observations(f, &provider, current.account().principal, &tree).await?;
    let restored = f
        .store
        .recheck_session_reference(scope, &reference, deadline())
        .await?;
    let VerifiedGroups::Available(groups) = restored.groups()? else {
        anyhow::bail!("available groups")
    };
    assert_eq!(groups.values()?, ["staff"]);
    let empty = DepartmentSnapshot::new("two".into(), tree.nodes().to_vec(), vec![])?;
    *f.oidc.groups.lock().unwrap() = UpstreamGroups::Present(vec![]);
    *f.oidc.department.lock().unwrap() = UpstreamDepartmentSnapshot::Present(empty.clone());
    let exchanges = f.oidc.calls.load(Ordering::SeqCst);
    let renewed = f
        .store
        .refresh_session(scope, secret(&first), deadline())
        .await?;
    assert_eq!(f.oidc.calls.load(Ordering::SeqCst), exchanges);
    assert_eq!(
        renewed.view().absolute_expires_at,
        first.view().absolute_expires_at
    );
    assert_login_observations(
        &f.store
            .inspect_session(scope, secret(&renewed), deadline())
            .await?,
        false,
    )?;
    let next = issued(
        finish(
            &service,
            begin(f, &service, &provider).await?,
            "observations",
        )
        .await?,
    );
    assert_login_observations(
        &f.store
            .inspect_session(scope, secret(&next), deadline())
            .await?,
        true,
    )?;
    assert_personnel_observations(f, &provider, current.account().principal, &empty).await?;
    assert_login_observations(
        &f.store
            .inspect_session(scope, secret(&renewed), deadline())
            .await?,
        false,
    )?;
    f.oidc.exchange_error.store(true, Ordering::SeqCst);
    assert!(
        finish(
            &service,
            begin(f, &service, &provider).await?,
            "observations"
        )
        .await
        .is_err()
    );
    f.oidc.exchange_error.store(false, Ordering::SeqCst);
    assert_login_observations(
        &f.store
            .inspect_session(scope, secret(&renewed), deadline())
            .await?,
        false,
    )?;
    *f.oidc.groups.lock().unwrap() = UpstreamGroups::Present(vec!["staff".into()]);
    *f.oidc.department.lock().unwrap() = UpstreamDepartmentSnapshot::NotConfigured;
    *f.oidc.issued_at.lock().unwrap() = None;
    Ok(())
}

async fn assert_personnel_observations(
    f: &Fixture,
    provider: &ProviderView,
    principal: rss_identity_core::PrincipalId,
    department: &rss_identity_core::department::DepartmentSnapshot,
) -> anyhow::Result<()> {
    let mut tx = f.owner.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    // Reuse the suite's admitted, read-only personnel role.
    sqlx::query("SET LOCAL ROLE \"Personnel Reader\"")
        .execute(&mut *tx)
        .await?;
    for (field, value) in [
        (
            PersonnelField::Groups(provider.id),
            if department.memberships().is_empty() {
                serde_json::json!([])
            } else {
                serde_json::json!(["staff"])
            },
        ),
        (
            PersonnelField::Departments(provider.id),
            serde_json::to_value(department)?,
        ),
    ] {
        let page =
            read_personnel_facts_on(&mut tx, f.instance, f.key.tenant, &[principal], field).await?;
        let [fact] = page.items.as_slice() else {
            anyhow::bail!("requested personnel fact")
        };
        assert_eq!(fact.principal, principal);
        assert_eq!(fact.status, ProfileStatus::Available);
        assert_eq!(fact.value, Some(value));
        assert_eq!(fact.expires_at, None);
        assert_eq!(page.next_transition_at(), None);
    }
    tx.rollback().await?;
    Ok(())
}

fn assert_login_observations(session: &AuthenticatedSession, empty: bool) -> anyhow::Result<()> {
    let VerifiedGroups::Available(groups) = session.groups()? else {
        anyhow::bail!("available groups")
    };
    assert_eq!(groups.values()?.is_empty(), empty);
    if !empty {
        assert_eq!(groups.values()?, ["staff"]);
    }
    let VerifiedDepartmentSnapshot::Available(department) = session.department_snapshot()? else {
        anyhow::bail!("available department")
    };
    assert_eq!(department.snapshot()?.memberships().is_empty(), empty);
    assert_eq!(
        department.snapshot()?.source_revision(),
        if empty { "two" } else { "one" }
    );
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered session and source lifecycle assertions"
)]
pub async fn session_summary(f: &Fixture) -> anyhow::Result<()> {
    login_observations(f).await?;
    let scope = binding(f.key.tenant);
    let s = service(f);
    let p = enabled(f, &s).await?;
    let oidc = first_oidc_session(f, &s, &p).await?;
    let oidc_actor = f
        .store
        .inspect_session(scope, secret(&oidc), deadline())
        .await?;
    let reference = oidc_actor.reference()?;
    let id = oidc_actor.view().id;
    assert!(reference_visible(&f.store, f, id.as_uuid()).await?);
    f.store
        .recheck_session_reference(scope, &reference, deadline())
        .await?;
    let checks = f.oidc.checks.load(Ordering::SeqCst);
    let approved = f
        .store
        .list_sessions(oidc_actor, None, 100, deadline())
        .await?;
    assert!(approved.sessions.iter().any(|v| v.id == id));
    assert_eq!(f.oidc.checks.load(Ordering::SeqCst) - checks, 1);
    security_options(f, &s, &p, &oidc).await?;
    damaged_origin(f, &p).await?;
    mixed_origins(f, &s, &p, id).await?;
    expired_damaged_origin(f, &p, id).await?;
    after_withdrawal(f, id, &reference).await
}

async fn security_options(
    f: &Fixture,
    s: &Federation,
    p: &ProviderView,
    oidc: &IssuedSession,
) -> anyhow::Result<()> {
    let scope = binding(f.key.tenant);
    let before = f.oidc.checks.load(Ordering::SeqCst);
    let actor = f
        .store
        .inspect_session(scope, secret(oidc), deadline())
        .await?;
    let after_inspect = f.oidc.checks.load(Ordering::SeqCst);
    assert_eq!(after_inspect - before, 1);
    let security = s.current_session_security(actor, deadline()).await?;
    assert_eq!(security.eligible_step_up_providers.len(), 1);
    assert_eq!(
        security.eligible_step_up_providers[0]
            .provider_id
            .to_string(),
        p.id.to_string()
    );
    let n = s.list_providers(f.actor().await?, deadline()).await?.len();
    assert_eq!(f.oidc.checks.load(Ordering::SeqCst) - after_inspect, n);
    Ok(())
}
async fn damaged_origin(f: &Fixture, p: &ProviderView) -> anyhow::Result<()> {
    sqlx::query("UPDATE identity_authority.external_identities SET issuer='malformed' WHERE provider_id=$1::uuid").bind(p.id.to_string()).execute(&f.owner).await?;
    assert!(matches!(
        f.store
            .list_sessions(f.actor().await?, None, 100, deadline())
            .await,
        Err(AuthorityError::RolledBack(_))
    ));
    sqlx::query(
        "UPDATE identity_authority.external_identities SET issuer=$2 WHERE provider_id=$1::uuid",
    )
    .bind(p.id.to_string())
    .bind(p.settings.issuer().as_str())
    .execute(&f.owner)
    .await?;
    Ok(())
}
async fn mixed_origins(
    f: &Fixture,
    s: &Federation,
    p: &ProviderView,
    id: rss_identity_core::SessionId,
) -> anyhow::Result<()> {
    let second = issued(finish(s, begin(f, s, p).await?, "manager").await?);
    let other = enabled(f, s).await?;
    link_fixture(f, &other, "other-manager").await?;
    let third = issued(finish(s, begin(f, s, &other).await?, "other-manager").await?);
    let local_actor = f.actor().await?;
    let start = f.oidc.checks.load(Ordering::SeqCst);
    let mixed = f
        .store
        .list_sessions(local_actor, None, 100, deadline())
        .await?;
    for id in [id, second.view().id, third.view().id] {
        assert!(mixed.sessions.iter().any(|v| v.id == id));
    }
    assert_eq!(f.oidc.checks.load(Ordering::SeqCst) - start, 2);
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "one staged trust withdrawal followed through pagination, proof and reconciliation"
)]
async fn after_withdrawal(
    f: &Fixture,
    id: rss_identity_core::SessionId,
    reference: &SessionReference,
) -> anyhow::Result<()> {
    let scope = binding(f.key.tenant);
    let withdrawn = withdrawn_authority(f).await?;
    let local = f.actor().await?;
    let local_id = local.view().id;
    let page = withdrawn
        .list_sessions(local, None, 100, deadline())
        .await?;
    assert!(page.sessions.iter().any(|v| v.id == local_id));
    assert!(!page.sessions.iter().any(|v| v.id == id));
    let empty = withdrawn
        .list_sessions(f.actor().await?, None, 1, deadline())
        .await?;
    assert!(empty.sessions.is_empty());
    assert_eq!(empty.next_cursor, Some(id));
    let next = withdrawn
        .list_sessions(f.actor().await?, empty.next_cursor, 100, deadline())
        .await?;
    assert!(next.sessions.iter().any(|v| v.id == local_id));
    assert!(reference_visible(&withdrawn, f, id.as_uuid()).await?);
    assert!(matches!(
        withdrawn
            .recheck_session_reference(scope, reference, deadline())
            .await,
        Err(AuthorityError::Rejected)
    ));
    service_on(withdrawn.clone(), settings().redirect_uri())
        .reconcile_assurance_profiles(scope, deadline())
        .await?;
    assert!(!reference_visible(&withdrawn, f, id.as_uuid()).await?);
    assert!(
        withdrawn
            .recheck_session_reference(scope, reference, deadline())
            .await
            .is_err()
    );
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "hold the origin read until the selected candidate expires, then follow its page cursor"
)]
async fn expired_damaged_origin(
    f: &Fixture,
    p: &ProviderView,
    id: rss_identity_core::SessionId,
) -> anyhow::Result<()> {
    let local = f.actor().await?;
    let local_id = local.view().id;
    let prior: i64 = sqlx::query_scalar(
        "SELECT idle_expires_at FROM identity_authority.sessions WHERE session_id=$1",
    )
    .bind(id.as_uuid())
    .fetch_one(&f.owner)
    .await?;
    let cutoff:i64=sqlx::query_scalar("UPDATE identity_authority.sessions SET idle_expires_at=floor(extract(epoch FROM clock_timestamp()))::bigint+4 WHERE session_id=$1 RETURNING idle_expires_at").bind(id.as_uuid()).fetch_one(&f.owner).await?;
    sqlx::query("UPDATE identity_authority.external_identities SET issuer='malformed' WHERE provider_id=$1::uuid").bind(p.id.to_string()).execute(&f.owner).await?;
    let mut gate = f.owner.begin().await?;
    sqlx::query("LOCK TABLE identity_authority.external_identities IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await?;
    let store = f.store.clone();
    let page = tokio::spawn(async move { store.list_sessions(local, None, 1, deadline()).await });
    wait_for_blocked_backend(f, pid).await?;
    // Release on the PostgreSQL wall-clock boundary used to select the page.
    sqlx::query(
        "SELECT pg_sleep(greatest(0, $1::bigint + 0.1 - extract(epoch FROM clock_timestamp())))",
    )
    .bind(cutoff)
    .execute(&mut *gate)
    .await?;
    gate.commit().await?;
    let page = page.await??;
    assert!(page.sessions.is_empty());
    assert_eq!(page.next_cursor, Some(id));
    sqlx::query(
        "UPDATE identity_authority.external_identities SET issuer=$2 WHERE provider_id=$1::uuid",
    )
    .bind(p.id.to_string())
    .bind(p.settings.issuer().as_str())
    .execute(&f.owner)
    .await?;
    let next = f
        .store
        .list_sessions(f.actor().await?, page.next_cursor, 100, deadline())
        .await?;
    assert!(next.sessions.iter().any(|v| v.id == local_id));
    sqlx::query("UPDATE identity_authority.sessions SET idle_expires_at=$2 WHERE session_id=$1")
        .bind(id.as_uuid())
        .bind(prior)
        .execute(&f.owner)
        .await?;
    Ok(())
}
