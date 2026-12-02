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
    let mut owner = f.owner.acquire().await?;
    sqlx::raw_sql("CREATE ROLE personnel LOGIN PASSWORD 'fixture-only'; CREATE ROLE combined LOGIN PASSWORD 'fixture-only'").execute(&mut *owner).await?;
    grant_personnel_fact_read(&mut owner, "personnel").await?;
    grant_personnel_fact_read(&mut owner, "combined").await?;
    grant_profile(&mut owner, "combined", AuthorityProfile::Runtime).await?;
    drop(owner);
    for role in ["personnel", "combined"] {
        personnel_reads(f, role).await?;
    }
    read_only_grant(f).await?;
    combined_runtime(f).await?;
    tenant_visibility(f).await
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
    ensure!(page.items.len() == 1 && page.items[0].principal == f.key.principal);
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
        f.policy.clone(),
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
    for (tenant, n) in [(A, 1_i64), (B, 0)] {
        let mut tx = c.begin().await?;
        service_login::fence(&mut tx, TenantId::parse(tenant)?).await?;
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM identity_authority.accounts WHERE tenant_id=$1::uuid",
        )
        .bind(A)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(rows == n, "RLS scope {tenant} saw {rows} accounts");
        tx.commit().await?;
    }
    Ok(())
}
