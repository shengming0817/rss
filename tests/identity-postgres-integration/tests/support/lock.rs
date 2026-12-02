use super::support::Fixture;
use anyhow::Result;
use std::time::Duration;
/// Wait for clients to reach this exact blocker before changing the database state.
pub async fn wait_for_lock(f: &Fixture, pid: i32, count: i64) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10),async {
        loop {
            let waiting:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))").bind(pid).fetch_one(&f.owner).await?;
            if waiting>=count {return Ok(());}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await?
}
