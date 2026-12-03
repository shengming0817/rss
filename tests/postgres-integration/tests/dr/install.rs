use super::*;
use anyhow::Context;
use rss_examples::recovery::deadline;
use rss_transactional_messaging::outbox::OutboxSettlement;
use rss_transactional_messaging_recovery::{Error, StoreFailureKind};
async fn counts(f: &fixture::Fixture) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT epoch,(SELECT count(*) FROM rss_transactional_messaging.dr_plans WHERE
                 tenant_id=$1::uuid), (SELECT count(*) FROM rss_transactional_messaging.dr_members WHERE
                 tenant_id=$1::uuid) FROM rss_transactional_messaging.tenant_epoch WHERE tenant_id=$1::uuid")
        .bind(fixture::TENANT).fetch_one(&f.admin).await?)
}
#[tokio::test]
async fn late_missing_member_rolls_back_epoch_plan_and_members() -> Result<()> {
    fixture::run_pg(false, async |f| {
        let store = setup(f).await?;
        let rt = runtime(f).await?;
        stage(&rt, "a", OutboxSettlement::Published(())).await?;
        let op = OperationId::new();
        let b = binding(1)?;
        let invalid = plan(b, op, vec![published("a")?, published("z")?]).await?;
        assert!(store.apply(&invalid, deadline()?).await.fold(
            |_| false,
            |_| false,
            |e| e == Error::NotFound,
            |_| false,
            |_| false,
            |_| false
        ));
        assert_eq!(counts(f).await?, (1, 0, 0));
        let good = plan(b, op, vec![published("a")?]).await?;
        let receipt = store.apply(&good, deadline()?).await.into_result()?;
        store.close().await;
        let reopened = connect(f, b.storage()).await?;
        assert_eq!(
            reopened.receipt(&good, deadline()?).await?,
            Some(receipt.clone())
        );
        assert_eq!(
            reopened.apply(&good, deadline()?).await.into_result()?,
            receipt
        );
        assert_eq!(
            reopened
                .apply(&invalid, deadline()?)
                .await
                .into_result()
                .err()
                .context("operation unexpectedly committed")?
                .error(),
            &Error::Conflict
        );
        assert_eq!(counts(f).await?, (2, 1, 1));
        rt.close().await;
        reopened.close().await;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn cutover_waits_for_admitted_work_and_rejects_each_stale_coordinate() -> Result<()> {
    fixture::run_pg(false, async |f| {
        let b = binding(1)?;
        let store = setup(f).await?;
        let rt = runtime(f).await?;
        stage(&rt, "cutover", OutboxSettlement::Published(())).await?;
        let p = plan(b, OperationId::new(), vec![published("cutover")?]).await?;
        let (entered, admitted) = tokio::sync::oneshot::channel();
        let (release, resume) = tokio::sync::oneshot::channel();
        let worker = rt.local_tx(b, deadline()?, move |tx| {
            Box::pin(async move {
                let pid = tx
                    .with_connection(|conn| {
                        Box::pin(async move {
                            sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                                .fetch_one(conn)
                                .await
                        })
                    })
                    .await?;
                let _ = entered.send(pid);
                let _ = resume.await;
                Ok(())
            })
        });
        let cutover = async {
            let blocker = admitted.await?;
            let observe = async {
                barrier::waiting(&f.admin, blocker, None).await?;
                assert_eq!(counts(f).await?, (1, 0, 0));
                let _ = release.send(());
                anyhow::Ok(())
            };
            let (applied, observed) = tokio::join!(store.apply(&p, deadline()?), observe);
            observed?;
            applied.into_result()?;
            anyhow::Ok(())
        };
        let (work, installed) = tokio::join!(worker, cutover);
        installed?;
        work.into_result()?;
        let old_worker = rt
            .local_tx(b, deadline()?, |_| Box::pin(async { Ok(()) }))
            .await;
        assert!(old_worker.fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true
        ));
        let stale = plan(b, OperationId::new(), vec![published("cutover")?]).await?;
        assert_eq!(
            store
                .apply(&stale, deadline()?)
                .await
                .into_result()
                .err()
                .context("operation unexpectedly committed")?
                .error(),
            &Error::Store(StoreFailureKind::OwnershipLost)
        );
        let current = binding(2)?;
        let wrong = ExecutionBinding::new(
            StorageIdentity::new([1; 16], [3; 16])?,
            current.tenant(),
            current.epoch(),
        );
        let foreign = connect(f, wrong.storage()).await?;
        let bad = plan(wrong, OperationId::new(), vec![published("cutover")?]).await?;
        assert_eq!(
            foreign
                .apply(&bad, deadline()?)
                .await
                .into_result()
                .err()
                .context("operation unexpectedly committed")?
                .error(),
            &Error::Store(StoreFailureKind::OwnershipLost)
        );
        let other = ExecutionBinding::new(
            b.storage(),
            rss_request_context::TenantId::parse("22222222-2222-2222-2222-222222222222")?,
            b.epoch(),
        );
        rt.local_tx(other, deadline()?, |_| Box::pin(async { Ok(()) }))
            .await
            .into_result()
            .context("unrelated tenant remains admitted")?;
        assert_eq!(counts(f).await?, (2, 1, 1));
        foreign.close().await;
        store.close().await;
        rt.close().await;
        Ok(())
    })
    .await
}
