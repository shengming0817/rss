use crate::fixture::Fixture;
use anyhow::{Context, Result};
use rss_examples::{
    ephemeral::EphemeralKey,
    recovery::{Timer, binding},
};
use rss_request_context::Deadline;
use rss_transactional_messaging::{
    fence::{Epoch, ExecutionBinding},
    policy::{ExecutionBudget, ExecutionDeadlines, OperationDeadline},
    transaction::LocalTxAttempt,
};
use rss_transactional_messaging_postgres::PgArchiveRepository;
use rss_transactional_messaging_recovery::{DeadLetterId, OperationId, Version, archive::*};
use std::time::Duration;
struct Allow;
impl Authorizer for Allow {
    async fn authorize(
        &self,
        c: Challenge<'_>,
        _: OperationDeadline,
    ) -> Result<Authorization, Error> {
        Ok(c.authorized())
    }
}
struct Observe;
impl Observer for Observe {
    fn observe(&self, _: Event) {}
}
pub struct Archive {
    pub pg: PgArchiveRepository,
    pub bound: ExecutionBinding,
    pub request: AuthorizedRequest,
    hot: HotKey<EphemeralKey>,
    cold: ArchiveKey<EphemeralKey>,
}
impl Archive {
    pub async fn new(f: &Fixture) -> Result<Self> {
        Self::with_operation(f, OperationId::new()).await
    }
    pub async fn with_operation(f: &Fixture, op: OperationId) -> Result<Self> {
        let i = f.typed("archive_worker")?;
        let bound = binding(&i.pg)?;
        let pg = PgArchiveRepository::connect(f.config("archive_worker")?, Timer, bound.storage())
            .await?;
        let request = authorize(
            &Allow,
            Request::new(
                bound.tenant(),
                DeadLetterId::parse(&i.dead_letter)?,
                op,
                Version::new(1)?,
                Retention::new(172800, 604800)?,
                Hold::Release,
            ),
            &Timer,
            Deadline::from_timeout(&Timer, Duration::from_secs(15))?,
        )
        .await?;
        Ok(Self {
            pg,
            bound,
            request,
            hot: HotKey(EphemeralKey::from_bytes(&i.hot_key, "example-hot")?),
            cold: ArchiveKey(EphemeralKey::from_bytes(&i.cold_key, "example-cold")?),
        })
    }
    pub async fn admin_tx(
        &self,
        f: &Fixture,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = f.admin.begin().await?;
        sqlx::query(
        "SELECT set_config('rss.tenant_id',$1,true), set_config('rss.execution_epoch','1',true),
                 set_config('rss.storage_target',repeat('01',16),true),
                 set_config('rss.storage_lineage',repeat('02',16),true)",
    )
    .bind(self.bound.tenant().to_string())
    .execute(&mut *tx)
    .await?;
        Ok(tx)
    }
    pub async fn expire_lease(&self, f: &Fixture) -> Result<()> {
        // Simulate the next eligible scheduler tick using only the test database clock state.
        let mut tx = self.admin_tx(f).await?;
        sqlx::query(
        "UPDATE rss_transactional_messaging.archive_jobs SET lease_until=clock_timestamp()-interval
                 '1 second' WHERE tenant_id=$1::uuid AND operation_id=$2::uuid",
    )
    .bind(self.bound.tenant().to_string())
    .bind(self.request.request().operation().to_string())
    .execute(&mut *tx)
    .await?;
        tx.commit().await?;
        Ok(())
    }

    pub fn binding(&self, epoch: i64) -> Result<ExecutionBinding> {
        Ok(ExecutionBinding::new(
            self.bound.storage(),
            self.bound.tenant(),
            Epoch::new(epoch)?,
        ))
    }
    pub async fn run(
        &self,
        store: &impl ArchiveObjectStore,
        epoch: i64,
    ) -> Result<LocalTxAttempt<Outcome, Error>> {
        let budget = ExecutionDeadlines::from_budget(
            &Timer,
            ExecutionBudget::new(Duration::from_secs(30), Duration::from_secs(5))?,
        )?;
        Ok(Box::pin(execute(
            &self.pg,
            self.binding(epoch)?,
            store,
            &self.hot,
            &self.cold,
            &self.request,
            &Timer,
            budget,
            &Observe,
        ))
        .await)
    }
    pub async fn capsule(&self, f: &Fixture) -> Result<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar(
            "SELECT capsule FROM rss_transactional_messaging.consumer_dead_letter WHERE
                 tenant_id=$1::uuid AND id=$2::uuid",
        )
        .bind(self.bound.tenant().to_string())
        .bind(self.request.request().id().to_string())
        .fetch_one(&f.admin)
        .await?)
    }
    pub async fn verified(&self, f: &Fixture, epoch: i64) -> Result<Object> {
        let row:(serde_json::Value,bool,bool,i64,Vec<u8>)=sqlx::query_as("SELECT o.object,o.prepared IS NULL,j.purged,o.verified_epoch,o.verified_lineage FROM
                 rss_transactional_messaging.archive_jobs j JOIN
                 rss_transactional_messaging.archive_objects o USING(tenant_id,operation_id,generation)
                 WHERE j.tenant_id=$1::uuid AND j.operation_id=$2::uuid AND o.verified")
            .bind(self.bound.tenant().to_string()).bind(self.request.request().operation().to_string()).fetch_one(&f.admin).await?;
        assert!(row.1 && row.2);
        assert_eq!(row.3, epoch);
        assert_eq!(row.4, self.bound.storage().lineage());
        assert!(self.capsule(f).await?.is_none());
        serde_json::from_value(row.0).context("recorded version")
    }
}

pub async fn run(
    scenario: impl AsyncFnOnce(
        &Fixture,
        &rss_transactional_messaging_recovery_s3::S3ArchiveStore,
    ) -> Result<()>,
) -> Result<()> {
    crate::s3::run(570, async |s| {
        let store = crate::s3::store(s).await?;
        crate::fixture::run(async |f| scenario(f, &store).await).await
    })
    .await
}
