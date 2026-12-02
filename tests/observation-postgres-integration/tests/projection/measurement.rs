use super::*;
use anyhow::{Context, ensure};
use serde_json::{Value, json};
#[tokio::test]
#[ignore = "explicit matched workload and baseline"]
async fn resident_pages_and_resolver_transfer() -> anyhow::Result<()> {
    let params: Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
    let sha = params["baseline"]
        .as_str()
        .context("expected baseline commit")?;
    ensure!(
        sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid baseline SHA"
    );
    let pages = usize::try_from(params["load"]["pages"].as_u64().context("missing pages")?)?;
    ensure!(
        matches!(pages, 1 | 2),
        "supported resident page counts: 1, 2"
    );
    let shape = params["load"]["shape"]
        .as_str()
        .context("expected small, large or mixed")?;
    let mode = params["configuration"]["mode"]
        .as_str()
        .context("expected reference or local")?;
    pg::prove(bridge::SCHEMAS,async |db|{
        let pg_version:i32=sqlx::query_scalar("SELECT current_setting('server_version_num')::integer").fetch_one(&db.admin).await?;
        ensure!(params["configuration"]["pg_version_num"]==pg_version && params["configuration"]["pool_connections"]==db.writer.options().get_max_connections(),"configuration differs from live database");
        let bytes=transfer::seed(db,shape).await?;
        let id=transfer::container(db).await?;
        let sample=transfer::sample(db,&id,mode,pages,true).await?;
        ensure!(sample.logical==bytes*pages as u64 && sample.source_bytes>0 && sample.resolve_bytes>0 && sample.rss.iter().all(Option::is_some),"incomplete workload or observation");
        println!("{}",json!({"parameters":params,"page_bytes":Batch::MAX_ENCODED_BYTES,"result":sample.json()}));
        Ok(())
    }).await
}
