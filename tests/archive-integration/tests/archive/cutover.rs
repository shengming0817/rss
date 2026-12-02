use crate::{combined::Archive, fixture};
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging::policy::OperationDeadline;
use rss_transactional_messaging_recovery::{OperationId, archive::*};
use rss_transactional_messaging_recovery_s3::S3ArchiveStore;
use tokio::sync::{Notify, OnceCell};
struct Observed<'a> {
    store: &'a S3ArchiveStore,
    version: OnceCell<Object>,
    arrived: Notify,
    resume: Notify,
}
impl ArchiveObjectStore for Observed<'_> {
    async fn put(&self, p: &Prepared, d: OperationDeadline) -> Result<Object, Error> {
        self.store.put(p, d).await
    }
    async fn inspect(
        &self,
        o: &Object,
        body: bool,
        d: OperationDeadline,
    ) -> Result<Option<Observation>, Error> {
        let observation = self.store.inspect(o, body, d).await?;
        if let Some(v) = &observation {
            self.version
                .set(v.object.clone())
                .map_err(|_| Error::Evidence)?;
            self.arrived.notify_one();
            self.resume.notified().await;
        }
        Ok(observation)
    }
}
#[tokio::test]
async fn inspection_before_cutover_cannot_authorize_hot_cleanup() -> Result<()> {
    crate::combined::run(scenario).await
}
async fn scenario(f: &fixture::Fixture, store: &S3ArchiveStore) -> Result<()> {
    let a = Archive::new(f).await?;
    let hot = a.capsule(f).await?.context("HOT source")?;
    let paused = Observed {
        store,
        version: OnceCell::new(),
        arrived: Notify::new(),
        resume: Notify::new(),
    };
    let cutover = async {
        paused.arrived.notified().await;
        let mut tx = f.admin.begin().await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true), set_config('rss.execution_epoch','1',true),
                 set_config('rss.storage_target',repeat('01',16),true),
                 set_config('rss.storage_lineage',repeat('02',16),true)")
            .bind(a.bound.tenant().to_string()).execute(&mut *tx).await?;
        let epoch:i64=sqlx::query_scalar("SELECT rss_transactional_messaging.apply_dr($1::uuid,$2,'broker',$3,$4,1)")
        .bind(OperationId::new().to_string()).bind([5u8;32].as_slice()).bind(serde_json::json!({"database":"fixture","broker":"fixture"}))
        .bind(serde_json::json!([{"message":"other","group":"archive","contract":"example","fingerprint":"ab".repeat(32)}])).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        assert_eq!(epoch, 2);
        paused.resume.notify_one();
        anyhow::Ok(())
    };
    let (old, ()) = tokio::try_join!(
        async {
            let r = a.run(&paused, 1).await?;
            anyhow::ensure!(
                paused.version.get().is_some(),
                "setup did not reach exact object read: {r:?}"
            );
            Ok(r)
        },
        cutover
    )?;
    assert!(
        old.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true
        ),
        "stale archive attempt must be fenced"
    );
    assert_eq!(a.capsule(f).await?, Some(hot));
    assert!(
        a.pg.receipt(a.binding(2)?, &a.request, deadline()?)
            .await?
            .is_none()
    );
    assert_eq!(a.run(store, 2).await?.into_result()?, Outcome::Purged);
    assert_eq!(
        &a.verified(f, 2).await?,
        paused.version.get().context("first observed version")?
    );
    a.pg.close().await;
    Ok(())
}
