use crate::{
    core_fixture::definition,
    effect::{Input, Remote},
    pg,
    support::*,
};
use anyhow::Result;
use rss_saga::{LeasePolicy, Scope};
use std::{io::Read as _, time::Duration};
#[tokio::test]
#[ignore = "exact child of recovery::worker_loss_after_external_write"]
async fn interrupted() -> Result<()> {
    let mut buf = Vec::new();
    std::io::stdin().take(65_537).read_to_end(&mut buf)?;
    anyhow::ensure!(buf.len() <= 65_536);
    let input: Input = serde_json::from_slice(&buf)?;
    let run = Run::new();
    let c = run.control();
    let scope = Scope::new(
        rss_request_context::TenantId::parse(pg::TENANT)?,
        input.instance,
    );
    let worker = rss_saga_postgres::PgStore::new(input.login.pool().await?, &c).await?;
    let (executor, _) = single(
        worker,
        &definition(&["one"])?,
        Remote::open(&input.redis, true).await?,
    )?;
    let executor = executor.with_lease_policy(LeasePolicy::new(Duration::from_secs(2))?);
    let report = executor.run(scope, 1, &c).await?;
    anyhow::bail!(
        "child returned before interruption: {:?}",
        report.head().status()
    )
}
