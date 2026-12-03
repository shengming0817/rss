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
        let operator = crate::dr_fixture::setup(f).await?;
        let message = rss_examples::sample_message::message(a.bound.tenant(), "restore-fresh")?;
        let identity = rss_transactional_messaging::inbox::ConsumerIdentity::new(
            a.bound.tenant(),
            rss_transactional_messaging::inbox::ConsumerGroup::parse("archive")?,
            message.envelope().id().clone(),
            message.envelope().metadata().contract().clone(),
        );
        let member = rss_transactional_messaging_recovery::dr::Member::Consumer {
            identity,
            fingerprint: message.fingerprint(),
        };
        let plan = crate::dr_fixture::plan(a.bound, OperationId::new(), vec![member]).await?;
        use rss_transactional_messaging_recovery::dr::Store;
        let receipt = operator.apply(&plan, deadline()?).await.into_result()?;
        operator.close().await;
        assert_eq!(receipt.epoch.get(), 2);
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
