use super::support::Fixture;
use anyhow::Result;
use std::time::Duration;
/// Wait for clients to reach this exact blocker before changing the database state.
pub async fn waiting_backend(f: &Fixture, pid: i32) -> Result<i32> {
    tokio::time::timeout(Duration::from_secs(10),async {
        loop {
            let waiting:Option<i32>=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)) LIMIT 1").bind(pid).fetch_optional(&f.owner).await?;
            if let Some(waiter)=waiting {return Ok(waiter);}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await?
}
