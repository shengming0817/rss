use crate::{service_login, support::*};
use anyhow::{Context, Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::{
    personnel_facts::{PersonnelField, read_personnel_facts_on},
    *,
};
use rss_request_context::TenantId;
use sqlx::Connection;

#[tokio::test]
async fn dedicated_reader_and_combined_login_observe_tenant_grants() -> Result<()> {
    run(Integrity::Plain, None, exercise).await
}

async fn exercise(f: &Fixture) -> Result<()> {
    seed_second_tenant(f).await?;
    configure_logins(f).await?;
    seed_personnel(f).await?;
    for role in ["personnel", "combined"] {
        personnel_reads(f, role).await?;
    }
    read_only_grant(f).await?;
    combined_runtime(f).await?;
    tenant_visibility(f).await?;
    access_admission(f).await
}
async fn configure_logins(f: &Fixture) -> Result<()> {
    let mut owner = f.owner.acquire().await?;
    sqlx::raw_sql("CREATE ROLE personnel LOGIN PASSWORD 'fixture-only'; CREATE ROLE combined LOGIN PASSWORD 'fixture-only'; CREATE ROLE access_login LOGIN PASSWORD 'fixture-only'").execute(&mut *owner).await?;
    grant_platform_subject_admission(&mut owner, "access_login").await?;
    grant_personnel_fact_read(&mut owner, "personnel").await?;
    grant_personnel_fact_read(&mut owner, "combined").await?;
    grant_profile(&mut owner, "combined", AuthorityProfile::Runtime).await?;
    ensure!(matches!(
        verify_storage_on(&mut owner, f.store.instance()).await,
        Err(AuthorityError::StorageIncompatible(
            StorageMismatch::UnsafeRole
        ))
    ));
    let mut tx = owner.begin().await?;
    sqlx::query("SET LOCAL SESSION AUTHORIZATION personnel")
        .execute(&mut *tx)
        .await?;
    ensure!(matches!(
        verify_personnel_connection(&mut tx).await,
        Err(AuthorityError::StorageIncompatible(
            StorageMismatch::UnsafeRole
        ))
    ));
    tx.rollback().await?;
    Ok(())
}
async fn seed_personnel(f: &Fixture) -> Result<()> {
    use rss_identity_core::profile::{Extensions, LocalProfile};
    let value = LocalProfile {
        display_name: Some("Alex".into()),
        username: None,
        email: None,
        extensions: Extensions::try_from(serde_json::json!({}))?,
        max_age_seconds: 3600,
    };
    f.store
        .update_local_profile(
            f.actor().await?,
            f.key,
            ProfileChange {
                operation_id: ProfileOperationId::now(),
                expected_revision: 0,
                value: Some(value),
            },
            deadline(),
        )
        .await?;
    f.store
        .login_local(
            binding(f.key.tenant),
            login("admin"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    Ok(())
}

async fn personnel_reads(f: &Fixture, role: &str) -> Result<()> {
    let mut c = service_login::connect(f, role).await?;
    verify_personnel_connection(&mut c).await?;
    let mut tx = c.begin().await?;
    service_login::fence(&mut tx, f.key.tenant).await?;
    let subject = [f.key.principal];
    let path = [String::from("displayName")];
    let field = || PersonnelField::Profile {
        source: ProfileSource::IdentityLocal,
        path: &path,
        max_age_seconds: std::num::NonZeroU32::MAX,
    };
    let page =
        read_personnel_facts_on(&mut tx, f.store.instance(), f.key.tenant, &subject, field())
            .await?;
    let [item] = page.items.as_slice() else {
        anyhow::bail!("expected one personnel fact")
    };
    ensure!(
        item.principal == f.key.principal
            && item.status == ProfileStatus::Available
            && item.value == Some(serde_json::json!("Alex"))
    );
    ensure!(matches!(
        read_personnel_facts_on(
            &mut tx,
            f.store.instance(),
            TenantId::parse(B)?,
            &subject,
            field()
        )
        .await,
        Err(AuthorityError::Rejected)
    ));
    tx.rollback().await?;
    Ok(())
}

async fn read_only_grant(f: &Fixture) -> Result<()> {
    let mut c = service_login::connect(f, "personnel").await?;
    let mut tx = c.begin().await?;
    service_login::fence(&mut tx, f.key.tenant).await?;
    let error = sqlx::query("UPDATE identity_authority.accounts SET enabled=enabled WHERE false")
        .execute(&mut *tx)
        .await
        .err()
        .context("reader unexpectedly allowed to update")?;
    ensure!(error.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"));
    tx.rollback().await?;
    Ok(())
}

async fn combined_runtime(f: &Fixture) -> Result<()> {
    let rt = f.runtime_as("combined").await?;
    let combined = Authority::connect_runtime(
        rt.clone(),
        f.kdf.clone(),
        f.config.clone(),
        binding(f.key.tenant),
        Manager::for_account(f.key),
        deadline(),
    )
    .await?;
    let session = combined
        .login_local(
            binding(f.key.tenant),
            login("admin"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    ensure!(
        combined
            .inspect_session(binding(f.key.tenant), secret(&session), deadline())
            .await?
            .account()
            == f.key
    );
    rt.close().await;
    Ok(())
}

async fn tenant_visibility(f: &Fixture) -> Result<()> {
    let mut c = service_login::connect(f, "combined").await?;
    for tenant in [A, B] {
        let mut tx = c.begin().await?;
        service_login::fence(&mut tx, TenantId::parse(tenant)?).await?;
        let visible: Vec<String> = sqlx::query_scalar(
            "SELECT tenant_id::text FROM identity_authority.accounts ORDER BY tenant_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        ensure!(visible == [tenant], "RLS scope {tenant} saw {visible:?}");
        tx.commit().await?;
    }
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "positive and withdrawn subject admission on the same Access login"
)]
async fn access_admission(f: &Fixture) -> Result<()> {
    use rss_identity_postgres::platform::{
        PlatformBinding, PlatformSubjectAdmissionError, admit_platform_subject_on,
    };
    let key = f
        .store
        .create_local_account(
            f.actor().await?,
            login("native-subject"),
            password(),
            deadline(),
        )
        .await?
        .key();
    let subject = PlatformBinding {
        instance: f.store.instance(),
        account: key,
        binding_id: uuid::Uuid::new_v4(),
        binding_epoch: 1,
        source_id: uuid::Uuid::new_v4(),
        source_version: 1,
        external_identity: None,
    };
    let mut c = service_login::connect(f, "access_login").await?;
    let mut tx = c.begin().await?;
    service_login::fence(&mut tx, key.tenant).await?;
    verify_storage_on(&mut tx, subject.instance).await?;
    let version = admit_platform_subject_on(&mut tx, subject.instance, &subject, None).await?;
    tx.commit().await?;
    f.store
        .set_account_enabled(f.actor().await?, key, false, deadline())
        .await?;
    let mut tx = c.begin().await?;
    service_login::fence(&mut tx, key.tenant).await?;
    ensure!(matches!(
        admit_platform_subject_on(&mut tx, subject.instance, &subject, Some(version)).await,
        Err(PlatformSubjectAdmissionError::Rejected)
    ));
    tx.rollback().await?;
    Ok(())
}

async fn seed_second_tenant(f: &Fixture) -> Result<()> {
    let tenant = TenantId::parse(B)?;
    let second = rss_identity_core::account::AccountKey {
        tenant,
        principal: rss_identity_core::PrincipalId::generate(),
    };
    let rt = f.runtime_as("identity_maintenance").await?;
    let maintenance = Authority::connect_maintenance(
        rt.clone(),
        f.kdf.clone(),
        f.config.clone(),
        binding(tenant),
        deadline(),
    )
    .await?;
    maintenance
        .initialize(
            binding(tenant),
            second,
            login("tenant-b"),
            password(),
            deadline(),
        )
        .await?;
    rt.close().await;
    Ok(())
}
