use crate::pg::Database;
use anyhow::{Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};
#[derive(Deserialize)]
pub struct Recipe<T> {
    pub baseline: String,
    pub load: T,
    configuration: Configuration,
}
#[derive(Deserialize)]
struct Configuration {
    pg_version_num: i32,
}
impl<T: DeserializeOwned> Recipe<T> {
    pub async fn read(db: &Database) -> Result<Self> {
        let raw = std::env::var("CI_MEASUREMENT")?;
        let r: Self = serde_json::from_str(&raw)?;
        ensure!(
            r.baseline.len() == 40 && r.baseline.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected comparison commit SHA"
        );
        let actual: i32 =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
                .fetch_one(&db.admin)
                .await?;
        ensure!(
            actual == r.configuration.pg_version_num,
            "actual PG version {actual} differs from measurement configuration"
        );
        println!("SAGA_MEASUREMENT {raw}");
        Ok(r)
    }
}
