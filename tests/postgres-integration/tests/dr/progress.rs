use super::*;
use anyhow::Context;
use rss_examples::recovery::deadline;
use rss_transactional_messaging::{
    inbox::*, message::SubscriptionIdentity,
    observability::TransactionalMessagingTransactionStatus as Status, outbox::*,
    policy::LeaseRenewalPolicy, transaction::*,
};
use rss_transactional_messaging_postgres::{PgConsumerTx, PgInboxStore, PgOutboxStore, PgRuntime};
use std::{sync::Arc, time::Duration};
async fn facts(f: &fixture::Fixture) -> Result<Vec<(String, String, Vec<u8>, i64)>> {
    Ok(sqlx::query_as("SELECT message_id,status,fingerprint,(extract(epoch FROM
                 automatic_retry_deadline)*1e6)::bigint FROM rss_transactional_messaging.outbox ORDER BY
                 message_id").fetch_all(&f.admin).await?)
}
#[tokio::test]
async fn republish_and_termination_preserve_original_success_and_deadline() -> Result<()> {
    fixture::run_pg(false, async |f| {
        let store = setup(f).await?;
        let rt = runtime(f).await?;
        for id in ["confirmed", "expired", "failed"] {
            stage(&rt, id, OutboxSettlement::Published(())).await?;
        }
        let installed = facts(f).await?;
        let p = plan(
            binding(1)?,
            OperationId::new(),
            vec![published("confirmed")?, published("expired")?, published("failed")?],
        )
        .await?;
        store.apply(&p, deadline()?).await.into_result()?;
        assert_eq!(facts(f).await?, installed);
        let mut clock = admin_tx(f, 2).await?;
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 second' WHERE message_id='expired'").execute(&mut *clock).await?;
        clock.commit().await?;
        let before = facts(f).await?;
        let b = binding(2)?;
        let outbox = relay(rt.clone())?;
        for _ in 0..2 {
            let claim = claim(&outbox, b).await?;
            let id = PgOutboxStore::<()>::message(&claim)
                .envelope()
                .id()
                .as_str();
            let disposition = match id {
                "confirmed" => OutboxSettlement::Published(()),
                "failed" => OutboxSettlement::DeadLetter,
                _ => anyhow::bail!("unexpected DR member"),
            };
            outbox
                .settle(claim, disposition, deadline()?)
                .await
                .into_result()?;
        }
        let reason = BlockReason::PermanentPublishFailure;
        assert_eq!(
            store
                .progress(&p, deadline()?)
                .await?
                .context("installed plan")?
                .members,
            [MemberStatus::Completed, MemberStatus::Blocked(BlockReason::DeadlineExpired), MemberStatus::Blocked(reason)]
        );
        let end = authorize_dr(
            &Allow,
            Plan::terminate(
                b.tenant(),
                OperationId::new(),
                b.storage(),
                b.epoch(),
                p.request().operation(),
                p.request().digest(),
            )?,
            &Timer,
            cutoff()?,
        )
        .await?;
        store.apply(&end, deadline()?).await.into_result()?;
        assert_eq!(
            store
                .progress(&p, deadline()?)
                .await?
                .context("historical progress")?
                .members,
            [
                MemberStatus::Completed,
                MemberStatus::Terminated(Some(BlockReason::DeadlineExpired)),
                MemberStatus::Terminated(Some(reason))
            ]
        );
        assert_eq!(facts(f).await?, before);
        rt.close().await;
        store.close().await;
        Ok(())
    })
    .await
}
fn consumer(b: ExecutionBinding, id: &str) -> Result<Member> {
    let m = message(b.tenant(), id)?;
    let envelope = m.envelope();
    Ok(Member::Consumer {
        identity: ConsumerIdentity::new(
            b.tenant(),
            ConsumerGroup::parse("dr")?,
            envelope.id().clone(),
            envelope.metadata().contract().clone(),
        ),
        fingerprint: m.fingerprint(),
    })
}
async fn consume(
    rt: &Arc<PgRuntime>,
    b: ExecutionBinding,
    id: &str,
    already_done: bool,
) -> Result<()> {
    let m = message(b.tenant(), id)?;
    let envelope = m.envelope();
    let meta = envelope.metadata();
    let subscription = SubscriptionIdentity::new(
        meta.domain().clone(),
        meta.route().clone(),
        meta.contract().clone(),
    );
    let verified = verify_ingress(
        &effect::Bound(b),
        ConsumerGroup::parse("dr")?,
        &subscription,
        envelope,
    )
    .map_err(|_| anyhow::anyhow!("fixture ingress"))?;
    let inbox = PgInboxStore::new(
        rt.clone(),
        LeaseRenewalPolicy::from_ttl(Duration::from_secs(30))?,
    )?;
    match inbox
        .claim(
            inbox
                .reserve_claim(b, verified.identity(), deadline()?)?
                .acquire()
                .await?,
        )
        .await?
    {
        IdempotencyDisposition::Terminal(receipt) if already_done => {
            assert_eq!(
                verified
                    .validate_terminal(receipt)
                    .map_err(|_| anyhow::anyhow!("wrong receipt"))?
                    .disposition(),
                TerminalDisposition::Succeeded
            );
        }
        IdempotencyDisposition::Acquired(claim) if !already_done => {
            let tx = PgConsumerTx::receipt_only(
                rt.clone(),
                effect::Write(TerminalDisposition::Succeeded),
            );
            assert_eq!(
                tx.execute(&claim, envelope, verified.receipt_intent(), deadline()?)
                    .await
                    .status(),
                Status::Committed
            );
        }
        _ => anyhow::bail!("unexpected consumer admission for {id}"),
    }
    Ok(())
}
#[tokio::test]
async fn broker_ahead_uses_the_existing_terminal_and_only_executes_fresh_members() -> Result<()> {
    fixture::run_pg(false, async |f| {
        sqlx::raw_sql(
            "CREATE TABLE public.effects(id text PRIMARY KEY); GRANT INSERT ON public.effects TO
                 recovery_runtime",
        )
        .execute(&f.admin)
        .await?;
        let rt = runtime(f).await?;
        let store = setup(f).await?;
        let b = binding(1)?;
        consume(&rt, b, "existing", false).await?;
        let p = plan(
            b,
            OperationId::new(),
            vec![consumer(b, "existing")?, consumer(b, "fresh")?],
        )
        .await?;
        store.apply(&p, deadline()?).await.into_result()?;
        assert_eq!(
            store
                .progress(&p, deadline()?)
                .await?
                .context("plan")?
                .members,
            [MemberStatus::Completed, MemberStatus::Pending]
        );
        consume(&rt, binding(2)?, "existing", true).await?;
        consume(&rt, binding(2)?, "fresh", false).await?;
        assert_eq!(
            store
                .progress(&p, deadline()?)
                .await?
                .context("plan")?
                .members,
            [MemberStatus::Completed, MemberStatus::Completed]
        );
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM public.effects ORDER BY id")
            .fetch_all(&f.admin)
            .await?;
        assert_eq!(ids, ["existing", "fresh"]);
        rt.close().await;
        store.close().await;
        Ok(())
    })
    .await
}
