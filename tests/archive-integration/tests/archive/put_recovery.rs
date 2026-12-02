use crate::{combined::Archive, fixture};
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::policy::OperationDeadline;
use rss_transactional_messaging_recovery::archive::*;
use rss_transactional_messaging_recovery_s3::S3ArchiveStore;
use std::sync::OnceLock;
struct LostAck<'a> {
    store: &'a S3ArchiveStore,
    written: OnceLock<Object>,
}
impl ArchiveObjectStore for LostAck<'_> {
    async fn put(&self, p: &Prepared, d: OperationDeadline) -> Result<Object, Error> {
        let actual = self.store.put(p, d).await?;
        self.written.set(actual).map_err(|_| Error::Evidence)?;
        Err(Error::Unavailable)
    }
    async fn inspect(
        &self,
        o: &Object,
        body: bool,
        d: OperationDeadline,
    ) -> Result<Option<Observation>, Error> {
        self.store.inspect(o, body, d).await
    }
}
#[tokio::test]
async fn lost_successful_put_resumes_identical_staged_bytes_and_version() -> Result<()> {
    crate::combined::run(scenario).await
}
async fn scenario(f: &fixture::Fixture, store: &S3ArchiveStore) -> Result<()> {
    let a = Archive::new(f).await?;
    let hot = a.capsule(f).await?.context("HOT source")?;
    let lost = LostAck {
        store,
        written: OnceLock::new(),
    };
    assert!(a.run(&lost, 1).await?.fold(
        |_| false,
        |_| false,
        |_| false,
        |_| false,
        |e| e == Error::Unavailable,
        |_| false
    ));
    let written = lost.written.get().context("real PUT must have succeeded")?;
    verify_staged(f, &a, store, written).await?;
    assert_eq!(a.capsule(f).await?, Some(hot));
    expire_lease(f, &a).await?;
    resume(f, &a, store, written).await
}

async fn resume(
    f: &fixture::Fixture,
    a: &Archive,
    store: &S3ArchiveStore,
    written: &Object,
) -> Result<()> {
    let operation = a.request.request().operation();
    a.pg.close().await;
    let reopened = Archive::with_operation(f, operation).await?;
    assert_eq!(
        reopened.run(store, 1).await?.into_result()?,
        Outcome::Purged
    );
    assert_eq!(reopened.verified(f, 1).await?, *written);
    reopened.pg.close().await;
    Ok(())
}

async fn expire_lease(f: &fixture::Fixture, a: &Archive) -> Result<()> {
    // Simulate the next eligible scheduler tick using only the test database clock state.
    let mut tx = f.admin.begin().await?;
    sqlx::query(
        "SELECT set_config('rss.tenant_id',$1,true), set_config('rss.execution_epoch','1',true),
                 set_config('rss.storage_target',repeat('01',16),true),
                 set_config('rss.storage_lineage',repeat('02',16),true)",
    )
    .bind(a.bound.tenant().to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE rss_transactional_messaging.archive_jobs SET lease_until=clock_timestamp()-interval
                 '1 second' WHERE tenant_id=$1::uuid AND operation_id=$2::uuid",
    )
    .bind(a.bound.tenant().to_string())
    .bind(a.request.request().operation().to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn verify_staged(
    f: &fixture::Fixture,
    a: &Archive,
    store: &S3ArchiveStore,
    written: &Object,
) -> Result<()> {
    let staged:Vec<u8>=sqlx::query_scalar("SELECT o.prepared FROM rss_transactional_messaging.archive_objects o JOIN
                 rss_transactional_messaging.archive_jobs j USING(tenant_id,operation_id,generation) WHERE
                 o.tenant_id=$1::uuid AND o.operation_id=$2::uuid AND NOT o.verified AND NOT j.purged")
    .bind(a.bound.tenant().to_string()).bind(a.request.request().operation().to_string()).fetch_one(&f.admin).await?;
    let actual = store
        .inspect(written, true, deadline()?)
        .await?
        .context("uploaded version")?;
    assert_eq!(actual.bytes.as_deref(), Some(staged.as_slice()));
    Ok(())
}
