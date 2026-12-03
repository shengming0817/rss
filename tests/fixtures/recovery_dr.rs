use crate::fixture;
use anyhow::Result;
use rss_examples::recovery::Timer;
use rss_request_context::Deadline;
use rss_transactional_messaging::{
    fence::{ExecutionBinding, StorageIdentity},
    policy::OperationDeadline,
};
use rss_transactional_messaging_postgres::PgDrStore;
use rss_transactional_messaging_recovery::{
    Authorization, Authorizer, Challenge, Error, OperationId, authorize_dr, dr::*,
};
use std::time::Duration;
struct Allow;
impl Authorizer for Allow {
    async fn authorize(
        &self,
        challenge: Challenge<'_>,
        _: OperationDeadline,
    ) -> Result<Authorization, Error> {
        Ok(challenge.authorized())
    }
}
pub async fn connect(f: &fixture::Fixture, storage: StorageIdentity) -> Result<PgDrStore> {
    Ok(PgDrStore::connect(f.config("dr_operator")?, Timer, storage).await?)
}
pub async fn setup(f: &fixture::Fixture) -> Result<PgDrStore> {
    sqlx::raw_sql("CREATE ROLE dr_operator LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS;
        GRANT USAGE ON SCHEMA rss_transactional_messaging TO dr_operator;
        GRANT EXECUTE ON FUNCTION rss_transactional_messaging.check_execution(),rss_transactional_messaging.apply_dr(uuid,bytea,text,jsonb,jsonb,bigint),rss_transactional_messaging.read_dr(uuid,bytea) TO dr_operator;").execute(&f.admin).await?;
    connect(f, crate::fence_fixture::storage()).await
}
pub async fn plan(
    bound: ExecutionBinding,
    op: OperationId,
    members: Vec<Member>,
) -> Result<AuthorizedPlan> {
    let p = Plan::new(
        bound.tenant(),
        op,
        bound.storage(),
        bound.epoch(),
        RestoreEvidence::new([3; 32], [4; 32])?,
        members,
    )?;
    Ok(authorize_dr(
        &Allow,
        p,
        &Timer,
        Deadline::from_timeout(&Timer, Duration::from_secs(15))?,
    )
    .await?)
}
