use super::support::*;
use anyhow::Result;
use rss_identity_postgres::{AuthenticatedSession, Authority};
use rss_request_context::{Clock, Deadline, ExecutionTimer};
use rss_transactional_messaging_postgres::PgRuntime;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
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

#[derive(Clone)]
pub struct ProofClock(watch::Sender<std::time::Instant>);
impl Clock for ProofClock {
    fn now(&self) -> std::time::Instant {
        *self.0.borrow()
    }
}
impl ExecutionTimer for ProofClock {
    async fn sleep_until(&self, deadline: Deadline) {
        let mut clock = self.0.subscribe();
        let _ = clock.wait_for(|now| deadline.is_expired(*now)).await;
    }
}

impl ProofClock {
    pub async fn issuer(f: &Fixture) -> Result<(Self, Arc<PgRuntime>, Authority)> {
        let clock = Self(watch::channel(TestClock.now()).0);
        let runtime = f.runtime_with_timer(RUNTIME, clock.clone()).await?;
        let issuer = Authority::connect_runtime(
            runtime.clone(),
            f.kdf.clone(),
            f.config.clone(),
            binding(f.key.tenant),
            Manager::for_account(f.key),
            deadline(),
        )
        .await?;
        Ok((clock, runtime, issuer))
    }
    pub async fn proof(
        &self,
        f: &Fixture,
        issuer: &Authority,
    ) -> Result<(Deadline, AuthenticatedSession)> {
        let cutoff = Deadline::from_timeout(self, Duration::from_secs(30))?;
        Ok((cutoff, f.actor_on(issuer, cutoff).await?))
    }
    pub fn advance_to(&self, cutoff: Deadline) {
        self.0.send_modify(|now| *now = cutoff.instant());
    }
}
