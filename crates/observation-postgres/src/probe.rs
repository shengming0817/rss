use rss_observation::{Error, ErrorKind};
use sqlx::PgConnection;
// PostgreSQL 16 canonical columns, constraints, indexes, policies and functions.
// Regenerate the fingerprint from the fresh installation and verify its admission.
const CATALOG: &str = "d833fbc16a89c088a436188e4a747a46";
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Profile {
    Reception,
    Retirement,
    Maintenance,
}

pub(crate) async fn validate(connection: &mut PgConnection, profile: Profile) -> Result<(), Error> {
    let valid: Option<bool> = sqlx::query_scalar(include_str!("probe.sql"))
        .bind(profile == Profile::Maintenance)
        .fetch_one(&mut *connection)
        .await
        .map_err(super::transaction::sql_error)?;
    let catalog: Option<String> = sqlx::query_scalar(include_str!("catalog.sql"))
        .fetch_one(&mut *connection)
        .await
        .map_err(super::transaction::sql_error)?;
    if valid != Some(true) || catalog.as_deref() != Some(CATALOG) {
        return Err(ErrorKind::Invariant.into());
    }
    if profile == Profile::Retirement {
        let authorized: bool = sqlx::query_scalar("SELECT has_function_privilege(current_user,'rss_observation.retire(text,numeric)','EXECUTE')")
            .fetch_one(connection).await.map_err(super::transaction::sql_error)?;
        if !authorized {
            return Err(ErrorKind::Unauthorized.into());
        }
    }
    Ok(())
}
