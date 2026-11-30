//! Identity owns its schema; host deployment owns database roles, RSS migrations and tenant fences.
use crate::{AuthorityError, AuthorityProfile, StorageMismatch};
use futures::future::BoxFuture;
use rss_identity_core::InstanceId;
use sqlx::{Connection, PgConnection};
pub const SCHEMA_VERSION: i32 = 1;
pub const MIGRATION_SQL: &str = include_str!("../migrations/0001_authority.sql");
const SCHEMA_SIGNATURE_SQL: &str = include_str!("schema-signature.sql");
pub const SCHEMA_SIGNATURE: &str = include_str!("schema-signature.sha256");
/// Compute the schema signature in a pinned catalog search path. Rolling back our
/// transaction or nested savepoint restores the caller's connection settings.
pub async fn schema_signature(
    connection: &mut PgConnection,
) -> Result<Option<String>, sqlx::Error> {
    in_catalog(connection, |c| Box::pin(signature(c))).await
}

async fn signature(c: &mut PgConnection) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(SCHEMA_SIGNATURE_SQL).fetch_one(c).await
}

// A host can borrow a SQLx transaction or issue BEGIN itself. Roll back only
// our settings, even when catalog inspection fails in a read-only transaction.
async fn in_catalog<T, F>(c: &mut PgConnection, inspect: F) -> Result<T, sqlx::Error>
where
    F: for<'a> FnOnce(&'a mut PgConnection) -> BoxFuture<'a, Result<T, sqlx::Error>>,
{
    const PIN: &str =
        "SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL quote_all_identifiers=off";
    if !c.is_in_transaction() && in_host_transaction(c).await? {
        sqlx::raw_sql("SAVEPOINT rss_identity_catalog")
            .execute(&mut *c)
            .await?;
        let result = async {
            sqlx::raw_sql(PIN).execute(&mut *c).await?;
            inspect(c).await
        }
        .await;
        sqlx::raw_sql(
            "ROLLBACK TO SAVEPOINT rss_identity_catalog; RELEASE SAVEPOINT rss_identity_catalog",
        )
        .execute(c)
        .await?;
        return result;
    }
    let mut tx = c.begin().await?;
    sqlx::raw_sql(PIN).execute(&mut *tx).await?;
    let result = inspect(&mut tx).await;
    tx.rollback().await?;
    result
}

// SQLx tracks only its own BEGIN. A read-only virtual XID also identifies a
// transaction opened by host SQL without assigning a permanent XID.
async fn in_host_transaction(c: &mut PgConnection) -> Result<bool, sqlx::Error> {
    const VXID: &str = "SELECT virtualtransaction FROM pg_catalog.pg_locks
        WHERE pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid()
        AND locktype OPERATOR(pg_catalog.=) 'virtualxid'
        AND mode OPERATOR(pg_catalog.=) 'ExclusiveLock' AND granted";
    let first: String = sqlx::query_scalar(VXID).fetch_one(&mut *c).await?;
    let second: String = sqlx::query_scalar(VXID).fetch_one(c).await?;
    Ok(first == second)
}

/// Run inside the host's migration transaction on an empty identity schema.
pub async fn install(
    connection: &mut PgConnection,
    instance: InstanceId,
) -> Result<(), sqlx::Error> {
    let major: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::int / 10000")
            .fetch_one(&mut *connection)
            .await?;
    if major != 17 {
        return Err(sqlx::Error::Protocol(
            "Identity schema requires PostgreSQL 17".into(),
        ));
    }
    sqlx::raw_sql(MIGRATION_SQL)
        .execute(&mut *connection)
        .await?;
    use ring::rand::SecureRandom;
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    ring::rand::SystemRandom::new()
        .fill(key.as_mut())
        .map_err(|_| sqlx::Error::Protocol("cursor key generation failed".into()))?;
    sqlx::query(
        "INSERT INTO identity_authority.deployment(authority_id,account_cursor_key) VALUES($1,$2)",
    )
    .bind(instance.as_uuid())
    .bind(key.as_slice())
    .execute(connection)
    .await?;
    Ok(())
}
/// Grant to a host-chosen role. Does not create users, pools, secrets, epochs or memberships.
pub async fn grant_profile(
    connection: &mut PgConnection,
    role: &str,
    profile: AuthorityProfile,
) -> Result<(), sqlx::Error> {
    let role = quoted_role(role)?;
    let sql = match profile {
        AuthorityProfile::Runtime => include_str!("grants-runtime.sql"),
        AuthorityProfile::Maintenance => include_str!("grants-maintenance.sql"),
        AuthorityProfile::Provisioning => include_str!("grants-provisioning.sql"),
    };
    // Only substitution is a quoted identifier; embedded quotes are doubled above.
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.replace("{role}", &role)))
        .execute(connection)
        .await?;
    Ok(())
}
/// Check installation identity, structure and the effective role's safety on
/// the host connection. PostgreSQL authorizes business statements as they run.
pub async fn verify_storage_on(
    c: &mut PgConnection,
    instance: InstanceId,
) -> Result<(), AuthorityError> {
    let mismatch = inspect_storage(c, instance)
        .await
        .map_err(AuthorityError::from_sql)?;
    mismatch.map_or(Ok(()), |e| Err(AuthorityError::StorageIncompatible(e)))
}

pub(crate) async fn inspect_storage(
    c: &mut PgConnection,
    instance: InstanceId,
) -> Result<Option<StorageMismatch>, sqlx::Error> {
    in_catalog(c, move |c| {
        Box::pin(async move {
            if let Some(failure) = catalog_mismatch(c).await? {
                return Ok(Some(failure));
            }
            let versions: Vec<i32> =
                sqlx::query_scalar("SELECT version FROM identity_authority.schema_version")
                    .fetch_all(&mut *c)
                    .await?;
            if versions != [SCHEMA_VERSION] {
                return Ok(Some(StorageMismatch::SchemaVersion));
            }
            let actual: Option<uuid::Uuid> =
                sqlx::query_scalar("SELECT authority_id FROM identity_authority.deployment")
                    .fetch_optional(c)
                    .await?;
            Ok((actual != Some(instance.as_uuid())).then_some(StorageMismatch::DeploymentIdentity))
        })
    })
    .await
}

/// Check storage and the authenticated backend LOGIN before using personnel
/// facts. The bounded function checks instance and tenant in the caller's transaction.
pub async fn verify_personnel_connection(c: &mut PgConnection) -> Result<(), AuthorityError> {
    let mismatch = in_catalog(c, |c| Box::pin(inspect_personnel(c)))
        .await
        .map_err(AuthorityError::from_sql)?;
    mismatch.map_or(Ok(()), |e| Err(AuthorityError::StorageIncompatible(e)))
}

async fn inspect_personnel(c: &mut PgConnection) -> Result<Option<StorageMismatch>, sqlx::Error> {
    let authenticated: bool = sqlx::query_scalar(
        "SELECT current_user=session_user AND EXISTS (SELECT FROM pg_stat_activity a
         JOIN pg_roles r ON r.oid=a.usesysid WHERE a.pid=pg_backend_pid() AND r.rolname=current_user)"
    ).fetch_one(&mut *c).await?;
    if !authenticated {
        return Ok(Some(StorageMismatch::UnsafeRole));
    }
    catalog_mismatch(c).await
}

async fn catalog_mismatch(c: &mut PgConnection) -> Result<Option<StorageMismatch>, sqlx::Error> {
    if signature(c).await?.as_deref() != Some(SCHEMA_SIGNATURE.trim()) {
        return Ok(Some(StorageMismatch::SchemaContract));
    }
    let (safe, functions): (bool, bool) = sqlx::query_as(include_str!("storage-security.sql"))
        .fetch_one(c)
        .await?;
    Ok(if !functions {
        Some(StorageMismatch::FunctionSecurity)
    } else if !safe {
        Some(StorageMismatch::UnsafeRole)
    } else {
        None
    })
}

/// Narrow metadata admission grants for a host business transaction role. In particular this
/// does not grant password, provider credential, session or profile-observation access.
pub async fn grant_profile_source_admission(
    c: &mut PgConnection,
    role: &str,
) -> Result<(), sqlx::Error> {
    let role = quoted_role(role)?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("GRANT USAGE ON SCHEMA identity_authority TO {role}; GRANT SELECT ON identity_authority.schema_version TO {role}; GRANT SELECT(singleton,authority_id) ON identity_authority.deployment TO {role}; GRANT EXECUTE ON FUNCTION identity_authority.share_host_tenant() TO {role}; GRANT SELECT(tenant_id,provider_id,enabled,config_version,settings) ON identity_authority.providers TO {role}; GRANT EXECUTE ON FUNCTION identity_authority.share_provider(uuid) TO {role};"))).execute(c).await?;
    Ok(())
}
/// Combined metadata and platform subject admission profile for a host business role.
/// This grants no credentials, session material, profile observations or write authority.
pub async fn grant_platform_subject_admission(
    c: &mut PgConnection,
    role: &str,
) -> Result<(), sqlx::Error> {
    grant_profile_source_admission(c, role).await?;
    let role = quoted_role(role)?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("GRANT SELECT(tenant_id,principal_id,enabled,auth_epoch) ON identity_authority.accounts TO {role}; GRANT SELECT(tenant_id,principal_id,active,epoch) ON identity_authority.memberships TO {role}; GRANT SELECT(tenant_id,principal_id,identity_id,provider_id) ON identity_authority.external_identities TO {role}; GRANT SELECT(revocation_epoch) ON identity_authority.providers TO {role}; GRANT EXECUTE ON FUNCTION identity_authority.share_subject(uuid) TO {role};"))).execute(c).await?;
    Ok(())
}
/// Grant only schema usage and execution of the bounded read function. The host owns the role.
pub async fn grant_personnel_fact_read(
    c: &mut PgConnection,
    role: &str,
) -> Result<(), sqlx::Error> {
    let role = quoted_role(role)?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA identity_authority TO {role}; GRANT EXECUTE ON FUNCTION identity_authority.personnel_facts(uuid,uuid,uuid[],text,text,text[],bigint) TO {role}"
    )))
    .execute(c).await?;
    Ok(())
}

fn quoted_role(role: &str) -> Result<String, sqlx::Error> {
    if role.is_empty() || role.len() > 63 || role.contains('\0') {
        return Err(sqlx::Error::Protocol("invalid role identifier".into()));
    }
    Ok(format!("\"{}\"", role.replace('"', "\"\"")))
}
