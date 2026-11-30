use crate::support::*;
use rss_identity_core::account::AccountKey;
use rss_request_context::TenantId;

#[allow(clippy::unwrap_used, reason = "test fixture")]
pub async fn roles(f: &Fixture) -> anyhow::Result<()> {
    let other = AccountKey {
        tenant: TenantId::parse(B)?,
        principal: f.key.principal,
    };
    f.maintenance
        .initialize(
            binding(other.tenant),
            other,
            login("admin"),
            password(),
            deadline(),
        )
        .await?;
    let mut tx = f.owner.begin().await?;
    fence(&mut tx, binding(f.key.tenant)).await?;
    sqlx::query("SET LOCAL ROLE identity_maintenance")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL search_path=identity_authority,pg_catalog")
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        rss_identity_postgres::schema_signature(&mut tx)
            .await?
            .as_deref(),
        Some(rss_identity_postgres::SCHEMA_SIGNATURE.trim())
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SHOW search_path")
            .fetch_one(&mut *tx)
            .await?,
        "identity_authority, pg_catalog"
    );
    let visible: Vec<String> =
        sqlx::query_scalar("SELECT tenant_id::text FROM identity_authority.accounts")
            .fetch_all(&mut *tx)
            .await?;
    assert_eq!(visible, [A]);
    let forbidden = sqlx::query("UPDATE identity_authority.accounts SET enabled=false")
        .execute(&mut *tx)
        .await;
    assert_eq!(
        forbidden
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("42501")
    );
    tx.rollback().await?;
    Ok(())
}

pub async fn quoted_personnel_reader(f: &Fixture) -> anyhow::Result<()> {
    use rss_identity_postgres::{
        AuthorityError, StorageMismatch, grant_personnel_fact_read, verify_personnel_connection,
    };
    use sqlx::Connection;

    let role = "Personnel Reader";
    let mut owner = f.owner.acquire().await?;
    sqlx::query(r#"CREATE ROLE "Personnel Reader" LOGIN PASSWORD 'fixture-only'"#)
        .execute(&mut *owner)
        .await?;
    grant_personnel_fact_read(&mut owner, role).await?;
    let options = f
        .owner
        .connect_options()
        .as_ref()
        .clone()
        .username(role)
        .password("fixture-only");
    let mut reader = sqlx::PgConnection::connect_with(&options).await?;
    verify_personnel_connection(&mut reader).await?;

    verify_raw_host_transaction(&mut reader).await?;

    let mut tx = owner.begin().await?;
    sqlx::query(r#"SET LOCAL SESSION AUTHORIZATION "Personnel Reader""#)
        .execute(&mut *tx)
        .await?;
    assert!(matches!(
        verify_personnel_connection(&mut tx).await,
        Err(AuthorityError::StorageIncompatible(
            StorageMismatch::UnsafeRole
        ))
    ));
    tx.rollback().await?;
    Ok(())
}

async fn verify_raw_host_transaction(reader: &mut sqlx::PgConnection) -> anyhow::Result<()> {
    // Raw host BEGIN has no SQLx transaction depth. Verification must leave
    // the host savepoint and connection settings intact on return.
    sqlx::raw_sql("BEGIN READ ONLY; SET LOCAL quote_all_identifiers=on; SAVEPOINT host_reader")
        .execute(&mut *reader)
        .await?;
    rss_identity_postgres::verify_personnel_connection(reader).await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>("SHOW quote_all_identifiers")
            .fetch_one(&mut *reader)
            .await?,
        "on"
    );
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT host_reader")
        .execute(&mut *reader)
        .await?;
    sqlx::raw_sql("ROLLBACK").execute(&mut *reader).await?;
    Ok(())
}

pub async fn check_delegation(f: &Fixture) -> anyhow::Result<()> {
    let mut shared = f.owner.begin().await?;
    sqlx::raw_sql("GRANT MAINTAIN ON rss_audit.records TO identity_maintenance; SET LOCAL ROLE identity_maintenance")
        .execute(&mut *shared).await?;
    rss_identity_postgres::verify_storage_on(&mut shared, f.instance).await?;
    shared.rollback().await?;

    let mut tx = f.owner.begin().await?;
    sqlx::raw_sql(
        "CREATE ROLE probe NOLOGIN CREATEDB; CREATE ROLE intermediary NOLOGIN;
        GRANT probe TO intermediary WITH INHERIT FALSE, SET TRUE;
        GRANT intermediary TO identity_maintenance WITH INHERIT TRUE, SET FALSE;
        SET LOCAL ROLE identity_maintenance",
    )
    .execute(&mut *tx)
    .await?;
    rss_identity_postgres::verify_storage_on(&mut tx, f.instance).await?;
    tx.rollback().await?;
    reject_protected_grants(f).await
}

async fn reject_protected_grants(f: &Fixture) -> anyhow::Result<()> {
    for grant in [
        "GRANT EXECUTE ON FUNCTION identity_authority.account_capacity_delta() TO identity_maintenance",
        "GRANT EXECUTE ON FUNCTION identity_authority.advance_directory_revision() TO identity_maintenance",
        "GRANT MAINTAIN ON identity_authority.accounts TO identity_maintenance",
        "GRANT REFERENCES ON identity_authority.accounts TO identity_maintenance",
        "GRANT REFERENCES(principal_id) ON identity_authority.accounts TO identity_maintenance",
        "GRANT UPDATE(value) ON identity_authority.directory_revisions TO identity_maintenance",
        "GRANT SET ON PARAMETER session_replication_role TO identity_maintenance",
        "CREATE ROLE probe NOLOGIN; GRANT SELECT ON identity_authority.schema_version TO probe WITH GRANT OPTION; GRANT probe TO identity_maintenance WITH INHERIT FALSE, SET TRUE",
        "CREATE ROLE probe NOLOGIN; GRANT SELECT ON identity_authority.schema_version TO probe WITH GRANT OPTION; GRANT probe TO identity_maintenance WITH INHERIT TRUE, SET FALSE",
        "CREATE ROLE probe NOLOGIN CREATEDB; GRANT probe TO identity_maintenance WITH INHERIT FALSE, SET TRUE",
        "CREATE ROLE probe NOLOGIN; GRANT probe TO identity_maintenance WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
    ] {
        let mut tx = f.owner.begin().await?;
        sqlx::raw_sql(grant).execute(&mut *tx).await?;
        sqlx::query("SET LOCAL ROLE identity_maintenance")
            .execute(&mut *tx)
            .await?;
        assert!(
            matches!(
                rss_identity_postgres::verify_storage_on(&mut tx, f.instance).await,
                Err(rss_identity_postgres::AuthorityError::StorageIncompatible(
                    rss_identity_postgres::StorageMismatch::UnsafeRole
                ))
            ),
            "unexpected acceptance or catalog error for {grant}"
        );
        tx.rollback().await?;
    }
    Ok(())
}

/// The schema attestation deliberately excludes ownership and ACLs. Exercise both
/// independently of the structural signature and of the consumer role grants.
pub async fn capacity_definer(f: &Fixture) -> anyhow::Result<()> {
    use rss_identity_postgres::verify_storage_on;
    let mut tx = f.owner.begin().await?;
    sqlx::raw_sql(
        "CREATE ROLE capacity_probe_owner NOLOGIN;
        ALTER FUNCTION identity_authority.account_capacity_delta() OWNER TO capacity_probe_owner;
        SET LOCAL ROLE identity_runtime",
    )
    .execute(&mut *tx)
    .await?;
    expect_definer_mismatch(&mut tx, f).await;
    sqlx::raw_sql("RESET ROLE;
        ALTER SCHEMA identity_authority OWNER TO capacity_probe_owner;
        ALTER FUNCTION identity_authority.advance_directory_revision() OWNER TO capacity_probe_owner;
        ALTER FUNCTION identity_authority.personnel_facts(uuid,uuid,uuid[],text,text,text[],bigint) OWNER TO capacity_probe_owner;
        ALTER FUNCTION identity_authority.share_host_tenant() OWNER TO capacity_probe_owner;
        ALTER FUNCTION identity_authority.share_subject(uuid) OWNER TO capacity_probe_owner;
        ALTER FUNCTION identity_authority.share_provider(uuid) OWNER TO capacity_probe_owner;
        ALTER FUNCTION identity_authority.lock_session(bytea,uuid,text,text,uuid) OWNER TO capacity_probe_owner;
        GRANT SELECT,UPDATE ON identity_authority.tenants,identity_authority.accounts,identity_authority.memberships,identity_authority.providers TO capacity_probe_owner;
        GRANT SELECT(tenant_id,kind,occupied),UPDATE(occupied) ON identity_authority.tenant_state TO capacity_probe_owner;
        SET LOCAL ROLE identity_runtime").execute(&mut *tx).await?;
    expect_definer_mismatch(&mut tx, f).await;
    sqlx::raw_sql("RESET ROLE;
        GRANT SELECT ON identity_authority.deployment,identity_authority.directory_revisions,
            identity_authority.external_identities,identity_authority.profile_observations,identity_authority.sessions TO capacity_probe_owner;
        GRANT INSERT,UPDATE(value) ON identity_authority.directory_revisions TO capacity_probe_owner;
        GRANT EXECUTE ON FUNCTION identity_authority.profile_path_scalar(jsonb,text[]) TO capacity_probe_owner;
        SET LOCAL ROLE identity_runtime").execute(&mut *tx).await?;
    verify_storage_on(&mut tx, f.instance).await?;
    sqlx::raw_sql("RESET ROLE; REVOKE UPDATE(occupied) ON identity_authority.tenant_state FROM capacity_probe_owner; SET LOCAL ROLE identity_runtime").execute(&mut *tx).await?;
    expect_definer_mismatch(&mut tx, f).await;
    tx.rollback().await?;
    Ok(())
}

async fn expect_definer_mismatch(c: &mut sqlx::PgConnection, f: &Fixture) {
    use rss_identity_postgres::{AuthorityError, StorageMismatch, verify_storage_on};
    assert!(matches!(
        verify_storage_on(c, f.instance).await,
        Err(AuthorityError::StorageIncompatible(
            StorageMismatch::FunctionSecurity
        ))
    ));
}
