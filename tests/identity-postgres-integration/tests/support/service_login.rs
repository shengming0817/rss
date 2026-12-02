use crate::support::Fixture;
use anyhow::Result;
use rss_request_context::TenantId;
use sqlx::{Connection, PgConnection};

pub async fn connect(f: &Fixture, role: &str) -> Result<PgConnection> {
    let options = f
        .owner
        .connect_options()
        .as_ref()
        .clone()
        .username(role)
        .password("fixture-only");
    Ok(PgConnection::connect_with(&options).await?)
}
pub async fn fence(c: &mut PgConnection, tenant: TenantId) -> Result<()> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.storage_target',repeat('01',16),true),set_config('rss.storage_lineage',repeat('02',16),true),set_config('rss.execution_epoch','1',true)").bind(tenant.to_string()).execute(c).await?;
    Ok(())
}
