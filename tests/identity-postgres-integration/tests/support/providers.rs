use crate::{support::*, upstream};
use anyhow::Result;
use uuid::Uuid;
pub async fn seed(f: &Fixture, ids: &[Uuid], stale: bool) -> Result<()> {
    sqlx::query("INSERT INTO identity_authority.providers(tenant_id,provider_id,config_version,revocation_epoch,enabled,settings,assurance_profile,credential_version)
        SELECT $1::uuid,id,1,1,true,$3,$4,1 FROM unnest($2::uuid[]) AS id")
        .bind(A).bind(ids).bind(serde_json::to_value(upstream::settings())?).bind([u8::from(!stale);32].as_slice()).execute(&f.owner).await?;
    Ok(())
}
pub fn ids(n: u32) -> Vec<Uuid> {
    (1..=n)
        .map(|i| Uuid::from_u128(u128::from(i) * 2))
        .collect()
}
