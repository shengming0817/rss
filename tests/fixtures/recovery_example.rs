//! Shared provisioning for the two recovery artifact scenarios; never a library dependency.
use crate::fence_fixture as fence;
use anyhow::Context;
use futures::FutureExt;
use rss_examples::recovery::{Input, config};
use rss_transactional_messaging_postgres::PgConfig;
use std::time::Duration;
pub const TENANT: &str = "11111111-1111-1111-1111-111111111111";
pub struct Fixture {
    pub admin: sqlx::PgPool,
    pub input: serde_json::Value,
}
impl Fixture {
    async fn install(pg: &testkit::DedicatedPg, seed_recovery: bool) -> anyhow::Result<Self> {
        let p = pg.params();
        let coordinates = |role: &str| {
            serde_json::json!({
                "host": p.host, "port": p.port, "database": p.database, "username": role,
                "password": "fixture-only", "pg_ca": pg.ca_pem(), "tenant": TENANT,
            })
        };
        let mut input = coordinates(&p.username);
        input["password"] = serde_json::json!(p.password);
        let admin = serde_json::from_value::<rss_examples::pg::Input>(input)?
            .pool()
            .await?;
        sqlx::raw_sql("CREATE ROLE example_owner LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE recovery_runtime LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; GRANT rss_tmsg_relay TO example_owner; GRANT CREATE ON DATABASE rss_test TO example_owner;").execute(&admin).await?;
        let mut input = coordinates("example_owner");
        if seed_recovery {
            sqlx::raw_sql("CREATE ROLE recovery_operator LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS; CREATE ROLE archive_worker LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS").execute(&admin).await?;
            use ring::rand::SecureRandom;
            let mut hot = [0u8; 32];
            let mut cold = [0u8; 32];
            ring::rand::SystemRandom::new()
                .fill(&mut hot)
                .map_err(|_| anyhow::anyhow!("example key generation failed"))?;
            ring::rand::SystemRandom::new()
                .fill(&mut cold)
                .map_err(|_| anyhow::anyhow!("example key generation failed"))?;
            input["hot_key"] = serde_json::json!(hot);
            input["cold_key"] = serde_json::json!(cold);
            input["dead_letter"] = serde_json::json!("00000000-0000-0000-0000-000000000091");
            match std::env::var("RSS_RECOVERY_INSTALL") {
                Ok(binary) => {
                    testkit::example_process::run_binary(&binary, &input, Duration::from_secs(45))
                        .await?;
                    eprintln!("external-provider-consumer PASS {binary}");
                }
                Err(std::env::VarError::NotPresent) => {
                    rss_examples::recovery::install(serde_json::from_value(input.clone())?).await?
                }
                Err(e) => return Err(e.into()),
            }
            sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO recovery_operator; GRANT SELECT ON rss_transactional_messaging.policy TO recovery_operator; GRANT SELECT,INSERT,UPDATE,DELETE ON rss_transactional_messaging.inbox TO recovery_operator; GRANT SELECT,UPDATE(status,recovery_version,lease_token,lease_until,retry_after) ON rss_transactional_messaging.outbox TO recovery_operator; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO recovery_operator; GRANT SELECT,INSERT,UPDATE(recovery_version) ON rss_transactional_messaging.consumer_dead_letter TO recovery_operator; GRANT SELECT,INSERT ON rss_transactional_messaging.recovery_operations TO recovery_operator; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint),rss_transactional_messaging.next_outbox_wakeup(uuid,text),rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid),rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO recovery_operator;").execute(&admin).await?;
            sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO archive_worker; GRANT SELECT ON rss_transactional_messaging.consumer_dead_letter,rss_transactional_messaging.archive_jobs,rss_transactional_messaging.archive_objects TO archive_worker; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.archive_claim(uuid,uuid,bigint,bytea,bigint,bigint,boolean,bigint,integer),rss_transactional_messaging.archive_prepare(uuid,uuid,bytea,jsonb,bytea),rss_transactional_messaging.archive_record(uuid,uuid,bytea,uuid,jsonb),rss_transactional_messaging.archive_purge(uuid,uuid,bytea,jsonb),rss_transactional_messaging.archive_missing(uuid,uuid,bytea,uuid,jsonb),rss_transactional_messaging.archive_fault(uuid,uuid,bytea,text) TO archive_worker;").execute(&admin).await?;
        } else {
            let owner = serde_json::from_value::<rss_examples::pg::Input>(input.clone())?
                .pool()
                .await?;
            sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
                .execute(&owner)
                .await?;
            owner.close().await;
        }
        sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO recovery_runtime; GRANT SELECT ON rss_transactional_messaging.policy TO recovery_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON rss_transactional_messaging.inbox TO recovery_runtime; GRANT SELECT ON rss_transactional_messaging.outbox TO recovery_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO recovery_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint),rss_transactional_messaging.next_outbox_wakeup(uuid,text),rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid),rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO recovery_runtime;").execute(&admin).await?;
        sqlx::raw_sql("GRANT EXECUTE ON FUNCTION rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid) TO recovery_runtime").execute(&admin).await?;
        fence::provision(&admin).await?;
        Ok(Self { admin, input })
    }
    pub fn typed(&self, role: &str) -> anyhow::Result<Input> {
        Ok(serde_json::from_value(self.input(role))?)
    }

    pub fn config(&self, role: &str) -> anyhow::Result<PgConfig> {
        config(&serde_json::from_value(self.input(role))?)
    }

    pub fn input(&self, role: &str) -> serde_json::Value {
        let mut input = self.input.clone();
        input["username"] = serde_json::json!(role);
        input
    }
}

pub async fn run(scenario: impl AsyncFnOnce(&Fixture) -> anyhow::Result<()>) -> anyhow::Result<()> {
    run_pg(true, scenario).await
}

pub async fn run_pg(
    seed_recovery: bool,
    scenario: impl AsyncFnOnce(&Fixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    #[allow(
        clippy::disallowed_methods,
        reason = "One preparation cutoff covers the container and schema."
    )]
    let end = tokio::time::Instant::now() + Duration::from_secs(300);
    let cleanup = Duration::from_secs(20);
    let pg = testkit::dedicated_postgres_tls("recovery-pg", "recovery-pg", end, cleanup).await?;
    let work = std::panic::AssertUnwindSafe(async {
        let f = tokio::time::timeout_at(end, Fixture::install(&pg, seed_recovery))
            .await
            .context("PG preparation timed out")?
            .context("PG installation")?;
        let behavior = tokio::time::timeout(Duration::from_secs(180), Box::pin(scenario(&f)))
            .await
            .context("behavior timed out")
            .and_then(|r| r.context("behavior"));
        let close = tokio::time::timeout(cleanup, f.admin.close())
            .await
            .context("PG pool cleanup");
        combine(behavior, close)
    })
    .catch_unwind()
    .await;
    let removed = tokio::time::timeout(cleanup, pg.remove())
        .await
        .context("PG cleanup timed out")
        .and_then(|r| r.context("PG cleanup"));
    match work {
        Ok(result) => combine(result, removed),
        Err(panic) => {
            if let Err(error) = removed {
                eprintln!("PG cleanup after panic: {error:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}
pub fn combine(primary: anyhow::Result<()>, cleanup: anyhow::Result<()>) -> anyhow::Result<()> {
    match (primary, cleanup) {
        (Err(first), Err(second)) => Err(first.context(format!("cleanup also failed: {second:#}"))),
        (Ok(()), other) | (other, Ok(())) => other,
    }
}
