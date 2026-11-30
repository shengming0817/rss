use rss_observation::{Error, ErrorKind};
use sqlx::PgConnection;
// PostgreSQL 16 canonical columns, constraints, indexes, policies and functions.
// Regenerate the fingerprint from the fresh installation and verify its admission.
const CATALOG: &str = "3feb0ef48210dac9ad019ee2795f1d96";
pub(crate) async fn validate(connection: &mut PgConnection) -> Result<(), Error> {
    let valid: Option<bool> = sqlx::query_scalar(include_str!("catalog.sql"))
        .bind(CATALOG)
        .fetch_one(connection)
        .await
        .map_err(super::transaction::sql_error)?;
    if valid != Some(true) {
        return Err(ErrorKind::Invariant.into());
    }
    Ok(())
}
