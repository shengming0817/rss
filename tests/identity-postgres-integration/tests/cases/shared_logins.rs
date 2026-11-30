//! Real service credentials and production grants for each partition of the three callers.
use crate::{federation_support as oidc, support::*};
use anyhow::{Context, Result};
use rss_identity_core::{
    InstanceId,
    account::PasswordKdf,
    federation::ProviderId,
    profile::{Extensions, LocalProfile},
};
use rss_identity_postgres::{
    personnel_facts::{PersonnelFactPage, PersonnelField, read_personnel_facts_on},
    platform::{PlatformBinding, PlatformSubjectAdmissionError, admit_platform_subject_on},
    *,
};
use rss_request_context::TenantId;
use sqlx::{Connection, PgConnection};
use std::{
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    sync::Arc,
};
use uuid::Uuid;

pub async fn run(f: &Fixture) -> Result<()> {
    let provider = oidc::enabled(f, &oidc::service(f)).await?;
    f.store
        .update_local_profile(
            f.actor().await?,
            f.key,
            ProfileChange {
                operation_id: ProfileOperationId::now(),
                expected_revision: 0,
                value: Some(LocalProfile {
                    display_name: Some("Alex".into()),
                    username: None,
                    email: Some("other-field@example.test".into()),
                    extensions: Extensions::try_from(serde_json::json!({}))?,
                    max_age_seconds: 3600,
                }),
            },
            deadline(),
        )
        .await?;
    let subject = PlatformBinding {
        instance: f.instance,
        account: f.key,
        binding_id: Uuid::new_v4(),
        binding_epoch: 1,
        source_id: Uuid::new_v4(),
        source_version: 1,
        external_identity: None,
    };
    for inherited in [false, true] {
        for (index, partition) in [[0, 1, 2], [0, 0, 1], [0, 1, 0], [0, 1, 1], [0, 0, 0]]
            .into_iter()
            .enumerate()
        {
            let prefix = format!("svc_{}_{index}", u8::from(inherited));
            let logins = install_logins(f, &prefix, partition, inherited).await?;
            exercise(f, &logins, &subject, provider.id)
                .await
                .with_context(|| format!("logins {logins:?}"))?;
        }
    }
    operation_profiles(f).await?;
    boundaries(f, &subject, provider.id).await
}

async fn install_logins(
    f: &Fixture,
    prefix: &str,
    partition: [usize; 3],
    inherited: bool,
) -> Result<[String; 3]> {
    let mut c = f.owner.acquire().await?;
    let mut tx = c.begin().await?;
    let logins = partition.map(|group| format!("{prefix}_{group}"));
    for (index, login) in logins.iter().enumerate() {
        if !logins[..index].contains(login) {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE ROLE {login} LOGIN PASSWORD 'fixture-only'"
            )))
            .execute(&mut *tx)
            .await?;
        }
        let role =
            if inherited {
                let grant = format!("{prefix}_grant_{index}");
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE ROLE {grant} NOLOGIN; GRANT {grant} TO {login} WITH INHERIT TRUE, SET FALSE"
            ))).execute(&mut *tx).await?;
                grant
            } else {
                login.clone()
            };
        match index {
            0 => grant_profile(&mut tx, &role, AuthorityProfile::Runtime).await?,
            1 => grant_platform_subject_admission(&mut tx, &role).await?,
            _ => grant_personnel_fact_read(&mut tx, &role).await?,
        }
    }
    tx.commit().await?;
    Ok(logins)
}

async fn connect(f: &Fixture, role: &str) -> Result<PgConnection> {
    let options = f
        .owner
        .connect_options()
        .as_ref()
        .clone()
        .username(role)
        .password("fixture-only");
    Ok(PgConnection::connect_with(&options).await?)
}

fn kdf() -> Result<Arc<PasswordKdf>> {
    Ok(Arc::new(PasswordKdf::new(
        NonZeroUsize::MIN,
        NonZeroU64::new(128 * 1024 * 1024).context("memory")?,
    )?))
}

async fn exercise(
    f: &Fixture,
    logins: &[String; 3],
    subject: &PlatformBinding,
    provider: ProviderId,
) -> Result<()> {
    let scope = binding(f.key.tenant);
    let runtime = f.runtime_as(&logins[0]).await?;
    let store = Authority::connect_runtime(
        runtime.clone(),
        kdf()?,
        f.config(),
        scope,
        f.policy.clone(),
        deadline(),
    )
    .await?;
    let issued = store
        .login_local(
            scope,
            login("admin"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    assert_eq!(
        store
            .inspect_session(scope, oidc::secret(&issued), deadline())
            .await?
            .account(),
        f.key
    );
    runtime.close().await;

    let mut access = connect(f, &logins[1]).await?;
    let mut tx = access.begin().await?;
    fence(&mut tx, scope).await?;
    verify_storage_on(&mut tx, f.instance).await?;
    admit_platform_subject_on(&mut tx, f.instance, subject, None).await?;
    let source = admit_profile_source_on(
        &mut tx,
        f.instance,
        f.key.tenant,
        ProfileSource::Idp { provider },
    )
    .await?;
    assert!(source.provider_config_version.is_some());
    tx.commit().await?;

    let mut reader = connect(f, &logins[2]).await?;
    verify_personnel_connection(&mut reader).await?;
    let mut tx = reader.begin().await?;
    fence(&mut tx, scope).await?;
    let page = read_field(&mut tx, f, f.instance, f.key.tenant, "displayName").await?;
    let [fact] = page.items.as_slice() else {
        anyhow::bail!("expected the requested principal")
    };
    assert_eq!(fact.principal, f.key.principal);
    assert_eq!(fact.status, ProfileStatus::Available);
    assert_eq!(fact.value, Some(serde_json::json!("Alex")));
    tx.commit().await?;
    Ok(())
}

async fn read_field(
    c: &mut PgConnection,
    f: &Fixture,
    instance: InstanceId,
    tenant: TenantId,
    name: &str,
) -> Result<PersonnelFactPage, AuthorityError> {
    read_personnel_facts_on(
        c,
        instance,
        tenant,
        &[f.key.principal],
        PersonnelField::Profile {
            source: ProfileSource::IdentityLocal,
            path: &[name.to_owned()],
            max_age_seconds: NonZeroU32::MAX,
        },
    )
    .await
}

async fn operation_profiles(f: &Fixture) -> Result<()> {
    let scope = binding(f.key.tenant);
    let runtime = f.runtime_as("svc_0_4_0").await?;
    let store = Authority::connect_runtime(
        runtime.clone(),
        kdf()?,
        f.config(),
        scope,
        f.policy.clone(),
        deadline(),
    )
    .await?;
    let maintenance =
        Authority::connect_maintenance(runtime.clone(), kdf()?, f.config(), scope, deadline())
            .await?;
    assert!(matches!(
        store
            .recover_local_password(scope, f.key, password(), deadline())
            .await,
        Err(AuthorityError::Rejected)
    ));
    assert!(matches!(
        maintenance
            .change_own_password(
                f.actor().await?,
                password(),
                password(),
                source(),
                deadline()
            )
            .await,
        Err(AuthorityError::Rejected)
    ));
    sqlx::query("REVOKE INSERT ON identity_authority.sessions FROM svc_0_4_0")
        .execute(&f.owner)
        .await?;
    assert!(matches!(
        store
            .login_local(
                scope,
                login("admin"),
                password(),
                source(),
                None,
                deadline()
            )
            .await,
        Err(AuthorityError::RolledBack(StorageFailure::PermissionDenied))
    ));
    runtime.close().await;
    Ok(())
}

async fn boundaries(f: &Fixture, subject: &PlatformBinding, provider: ProviderId) -> Result<()> {
    let mut reader = connect(f, "svc_0_0_2").await?;
    let mut tx = reader.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    let denied = sqlx::query("UPDATE identity_authority.accounts SET enabled=false WHERE false")
        .execute(&mut *tx)
        .await
        .err()
        .context("dedicated reader could write")?;
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    tx.rollback().await?;

    let mut shared = connect(f, "svc_0_4_0").await?;
    let mut tx = shared.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    let other = InstanceId::generate();
    assert_eq!(
        verify_storage_on(&mut tx, other).await,
        Err(AuthorityError::StorageIncompatible(
            StorageMismatch::DeploymentIdentity
        ))
    );
    for (instance, tenant, field) in [
        (other, f.key.tenant, "displayName"),
        (f.instance, TenantId::parse(B)?, "displayName"),
        (f.instance, f.key.tenant, "passwordHash"),
    ] {
        assert!(matches!(
            read_field(&mut tx, f, instance, tenant, field).await,
            Err(AuthorityError::Rejected)
        ));
    }
    tx.rollback().await?;
    sqlx::query("UPDATE identity_authority.profile_observations SET observed_at=1,expires_at=2 WHERE source='local'")
        .execute(&f.owner).await?;
    sqlx::query("UPDATE identity_authority.providers SET enabled=false WHERE provider_id=$1::uuid")
        .bind(provider.to_string())
        .execute(&f.owner)
        .await?;
    let mut tx = shared.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    let page = read_field(&mut tx, f, f.instance, f.key.tenant, "displayName").await?;
    assert_eq!(
        (page.items[0].status, &page.items[0].value),
        (ProfileStatus::Expired, &None)
    );
    assert!(matches!(
        admit_profile_source_on(
            &mut tx,
            f.instance,
            f.key.tenant,
            ProfileSource::Idp { provider }
        )
        .await,
        Err(ProfileSourceAdmissionError::Rejected)
    ));
    tx.commit().await?;
    sqlx::query("UPDATE identity_authority.accounts SET enabled=false WHERE principal_id=$1")
        .bind(f.key.principal.as_uuid())
        .execute(&f.owner)
        .await?;
    let mut tx = shared.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    assert!(matches!(
        admit_platform_subject_on(&mut tx, f.instance, subject, None).await,
        Err(PlatformSubjectAdmissionError::Rejected)
    ));
    let page = read_field(&mut tx, f, f.instance, f.key.tenant, "displayName").await?;
    assert_eq!(
        (page.items[0].status, &page.items[0].value),
        (ProfileStatus::Unavailable, &None)
    );
    tx.commit().await?;
    missing_grant(f, &mut shared, subject, provider).await
}

async fn missing_grant(
    f: &Fixture,
    shared: &mut PgConnection,
    subject: &PlatformBinding,
    provider: ProviderId,
) -> Result<()> {
    sqlx::query("REVOKE EXECUTE ON FUNCTION identity_authority.personnel_facts(uuid,uuid,uuid[],text,text,text[],bigint) FROM svc_0_4_0")
        .execute(&f.owner).await?;
    sqlx::raw_sql("REVOKE EXECUTE ON FUNCTION identity_authority.share_subject(uuid),identity_authority.share_provider(uuid) FROM svc_0_4_0")
        .execute(&f.owner).await?;
    let mut tx = shared.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    assert!(matches!(
        admit_platform_subject_on(&mut tx, f.instance, subject, None).await,
        Err(PlatformSubjectAdmissionError::Storage(
            rss_transactional_messaging_postgres::PgError::PermissionDenied(_)
        ))
    ));
    tx.rollback().await?;
    let mut tx = shared.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    assert!(matches!(
        admit_profile_source_on(
            &mut tx,
            f.instance,
            f.key.tenant,
            ProfileSource::Idp { provider }
        )
        .await,
        Err(ProfileSourceAdmissionError::Storage(
            rss_transactional_messaging_postgres::PgError::PermissionDenied(_)
        ))
    ));
    tx.rollback().await?;
    verify_personnel_connection(shared).await?;
    let mut tx = shared.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    admit_profile_source_on(
        &mut tx,
        f.instance,
        f.key.tenant,
        ProfileSource::IdentityLocal,
    )
    .await?;
    assert!(matches!(
        read_field(&mut tx, f, f.instance, f.key.tenant, "displayName").await,
        Err(AuthorityError::PermissionDenied)
    ));
    tx.rollback().await?;
    Ok(())
}
