use super::*;
pub(super) async fn fixture_sql(
    owner: &sqlx::PgPool,
    epoch: i64,
    sql: &'static str,
) -> anyhow::Result<()> {
    let mut tx = owner.begin().await?;
    sqlx::query("SELECT set_config('rss.execution_epoch',$1,true)")
        .bind(epoch.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
pub(super) async fn runtime(
    config: &PgConfig,
) -> anyhow::Result<(Arc<PgRuntime>, PgOutboxStore<()>)> {
    let r = Arc::new(
        Box::pin(PgRuntime::connect(
            config.clone(),
            Timer::new(),
            binding(1)?.storage(),
        ))
        .await?,
    );
    let outbox = PgOutboxStore::new(
        r.clone(),
        rss_transactional_messaging::message::MessagingDomain::parse("orders")?,
        budget()?,
    )?;
    Ok((r, outbox))
}
pub(super) async fn status(
    store: &PgDrStore,
    p: &AuthorizedPlan,
) -> anyhow::Result<Vec<MemberStatus>> {
    Ok(store
        .progress(p, deadline())
        .await?
        .ok_or_else(|| anyhow::anyhow!("progress"))?
        .members)
}
#[allow(clippy::cognitive_complexity)] // reason: negative fact cases assert atomic epoch and receipt behavior on one database.
async fn invalid_facts(owner: &sqlx::PgPool, store: &PgDrStore) -> anyhow::Result<()> {
    let reference = plan("published", 3, OperationId::new()).await?;
    for member in [
        Member::Outbox {
            message: reference.request().members()[0].message().clone(),
            fingerprint: rss_transactional_messaging::message::MessageFingerprint::from_bytes(
                [9; 32],
            ),
            version: Version::new(1)?,
        },
        Member::Outbox {
            message: reference.request().members()[0].message().clone(),
            fingerprint: reference.request().members()[0].fingerprint(),
            version: Version::new(2)?,
        },
    ] {
        let clock = Timer::new();
        let p = authorize_dr(
            &Allow,
            Plan::new(
                tenant(),
                OperationId::new(),
                binding(3)?.storage(),
                Epoch::new(3)?,
                RestoreEvidence::new([3; 32], [4; 32])?,
                vec![member],
            )?,
            &clock,
            clock.cutoff(),
        )
        .await?;
        assert!(store.apply(&p, deadline()).await.fold(
            |_| false,
            |_| false,
            |e| e == Error::Conflict,
            |_| false,
            |_| false,
            |_| false
        ));
        assert!(store.receipt(&p, deadline()).await?.is_none());
    }
    // Persist a fixture copy outside a pooled session's temporary namespace.
    fixture_sql(owner,3,"CREATE TABLE public.dr_original AS SELECT envelope,payload,fingerprint,automatic_retry_deadline FROM rss_transactional_messaging.outbox WHERE message_id='published'; UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 second' WHERE message_id='published'").await?;
    assert!(store.apply(&reference, deadline()).await.fold(
        |_| false,
        |_| false,
        |e| e == Error::Expired,
        |_| false,
        |_| false,
        |_| false
    ));
    assert!(store.receipt(&reference, deadline()).await?.is_none());
    fixture_sql(owner,3,"UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=(SELECT automatic_retry_deadline FROM public.dr_original) WHERE message_id='published'").await?;
    let epoch: i64 = sqlx::query_scalar(
        "SELECT epoch FROM rss_transactional_messaging.tenant_epoch WHERE tenant_id=$1::uuid",
    )
    .bind(tenant().to_string())
    .fetch_one(owner)
    .await?;
    assert_eq!(epoch, 3);
    Ok(())
}
async fn mixed_source_plan(owner: &sqlx::PgPool) -> anyhow::Result<AuthorizedPlan> {
    use rss_transactional_messaging::message::*;
    let template = message("dr-corrupt-peer");
    let m = template.metadata();
    let peer = MessageEnvelope::new(
        template.id().clone(),
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                tenant(),
                m.occurred_at(),
                m.domain().clone(),
                m.route().clone(),
                m.contract().clone(),
            ),
            MessageMetadataExtensions::default(),
        ),
        vec![7],
    );
    let mut tx = owner.begin().await?;
    sqlx::query("SELECT set_config('rss.execution_epoch','5',true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT rss_transactional_messaging.append_outbox($1,$2)")
        .bind(peer.canonical_bytes())
        .bind(serde_json::json!({"trace":null,"tenant_authority":null}))
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published',automatic_retry_deadline=clock_timestamp()+interval '1 day' WHERE message_id='dr-corrupt-peer'").execute(&mut *tx).await?;
    tx.commit().await?;
    let members = [peer, message("published")]
        .into_iter()
        .map(|source| {
            Ok(Member::Outbox {
                message: source.id().clone(),
                fingerprint: MessageFingerprint::of(&source),
                version: Version::new(1)?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let plan = Plan::new(
        tenant(),
        OperationId::new(),
        binding(5)?.storage(),
        Epoch::new(5)?,
        RestoreEvidence::new([3; 32], [4; 32])?,
        members,
    )?;
    let clock = Timer::new();
    Ok(authorize_dr(&Allow, plan, &clock, clock.cutoff()).await?)
}

async fn retry_at_original_deadline(
    owner: &sqlx::PgPool,
    outbox: &PgOutboxStore<()>,
    plan: &AuthorizedPlan,
    capacity: std::num::NonZeroUsize,
) -> anyhow::Result<()> {
    let claim = outbox
        .claim_partition_heads(binding(4)?, capacity, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("due DR retry"))?;
    sqlx::query("UPDATE rss_transactional_messaging.policy SET retry_initial_seconds=2147483647,retry_max_seconds=2147483647").execute(owner).await?;
    outbox
        .settle(claim, OutboxSettlement::Retry, deadline())
        .await
        .into_result()?;
    let capped:bool=sqlx::query_scalar("SELECT m.retry_after=o.automatic_retry_deadline AND m.message_id=o.message_id
        FROM rss_transactional_messaging.dr_members m JOIN rss_transactional_messaging.outbox o ON o.seq=m.outbox_seq
        WHERE m.operation_id=$1::uuid AND m.message_id='published'").bind(plan.request().operation().to_string()).fetch_one(owner).await?;
    assert!(capped);
    fixture_sql(owner,4,"UPDATE rss_transactional_messaging.dr_members SET retry_after=clock_timestamp()-interval '1 second' WHERE status='pending'").await
}
#[allow(clippy::cognitive_complexity)] // reason: ordered DR states and partition admission are one observable database protocol.
pub async fn run(
    owner: &sqlx::PgPool,
    config: &PgConfig,
    operator: &PgConfig,
) -> anyhow::Result<()> {
    let store3 = Box::pin(PgDrStore::connect(
        operator.clone(),
        Timer::new(),
        (binding(3)?).storage(),
    ))
    .await?;
    Box::pin(invalid_facts(owner, &store3)).await?;
    let p = plan("published", 3, OperationId::new()).await?;
    committed(store3.apply(&p, deadline()).await)?;
    let (r4, outbox4) = runtime(config).await?;
    let two = std::num::NonZeroUsize::new(2).ok_or_else(|| anyhow::anyhow!("limit"))?;
    let batch = outbox4
        .claim_partition_heads(binding(4)?, two, deadline())
        .await
        .into_result()?;
    assert_eq!(
        batch.len(),
        1,
        "DR head prevents successor admission in the same batch"
    );
    assert_eq!(status(&store3, &p).await?, vec![MemberStatus::Publishing]);
    let held = outbox4.next_wakeup(binding(4)?, deadline()).await?;
    assert!(
        !held.due_now() && held.next_deadline().is_some(),
        "DR member lease controls wakeup while its source is published"
    );
    let claim = batch
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("claim"))?;
    assert!(
        outbox4
            .claim_partition_heads(binding(4)?, two, deadline())
            .await
            .into_result()?
            .is_empty()
    );
    let before: i64 =
        sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint")
            .fetch_one(owner)
            .await?;
    outbox4
        .settle(claim, OutboxSettlement::Retry, deadline())
        .await
        .into_result()?;
    let (retry_us, observed_us, count): (i64,i64,i32) = sqlx::query_as(
        "SELECT (extract(epoch FROM retry_after)*1000000)::bigint,(extract(epoch FROM clock_timestamp())*1000000)::bigint,retry_count
         FROM rss_transactional_messaging.dr_members WHERE message_id='published' AND operation_id=$1::uuid")
        .bind(p.request().operation().to_string()).fetch_one(owner).await?;
    assert!((before..=observed_us).contains(&(retry_us - 3_000_000)));
    assert_eq!(count, 1);
    assert_eq!(status(&store3, &p).await?, vec![MemberStatus::Pending]);
    let retry = outbox4.next_wakeup(binding(4)?, deadline()).await?;
    assert!(
        !retry.due_now() && retry.next_deadline().is_some(),
        "DR member retry controls wakeup"
    );
    assert!(
        outbox4
            .claim_partition_heads(binding(4)?, two, deadline())
            .await
            .into_result()?
            .is_empty()
    );
    fixture_sql(owner,4,"UPDATE rss_transactional_messaging.dr_members SET retry_after=clock_timestamp()-interval '1 second' WHERE status='pending'").await?;
    assert!(
        outbox4
            .next_wakeup(binding(4)?, deadline())
            .await?
            .due_now()
    );
    Box::pin(retry_at_original_deadline(owner, &outbox4, &p, two)).await?;
    let claim = outbox4
        .claim_partition_heads(binding(4)?, two, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("retry"))?;
    let dead_letter = outbox4.settlement_recovery(
        &claim,
        rss_transactional_messaging::outbox::OutboxDisposition::DeadLetter,
    )?;
    let published = outbox4.settlement_recovery(
        &claim,
        rss_transactional_messaging::outbox::OutboxDisposition::Published,
    )?;
    assert!(
        outbox4
            .resolve_settlement(&published, deadline())
            .await
            .into_result()?
            .is_none(),
        "published source is not proof of this DR member's completion"
    );
    outbox4
        .settle(claim, OutboxSettlement::DeadLetter, deadline())
        .await
        .into_result()?;
    assert_eq!(
        status(&store3, &p).await?,
        vec![MemberStatus::Blocked(BlockReason::PermanentPublishFailure)]
    );
    assert_eq!(
        outbox4
            .resolve_settlement(&dead_letter, deadline())
            .await
            .into_result()?,
        Some(rss_transactional_messaging::outbox::OutboxDisposition::DeadLetter)
    );
    assert!(
        outbox4
            .resolve_settlement(&published, deadline())
            .await
            .into_result()?
            .is_none()
    );
    for _ in 0..3 {
        let idle = outbox4
            .claim_partition_heads(binding(4)?, two, deadline())
            .await
            .into_result()?;
        assert!(idle.is_empty());
        assert_eq!(
            idle.scan_progress(),
            rss_transactional_messaging::outbox::OutboxScanProgress::Complete
        );
    }
    let blocked = outbox4.next_wakeup(binding(4)?, deadline()).await?;
    assert!(
        !blocked.due_now() && blocked.next_deadline().is_none(),
        "blocked DR head cannot schedule its successor"
    );
    let store4 = Box::pin(PgDrStore::connect(
        operator.clone(),
        Timer::new(),
        (binding(4)?).storage(),
    ))
    .await?;
    let expired = plan("published", 4, OperationId::new()).await?;
    committed(store4.apply(&expired, deadline()).await)?;
    assert!(
        outbox4
            .resolve_settlement(&dead_letter, deadline())
            .await
            .fold(
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| false,
                |_| true
            ),
        "a new DR generation fences the old recovery handle"
    );
    let store5 = Box::pin(PgDrStore::connect(
        operator.clone(),
        Timer::new(),
        (binding(5)?).storage(),
    ))
    .await?;
    assert_eq!(
        status(&store5, &p).await?,
        vec![MemberStatus::Superseded(Some(
            BlockReason::PermanentPublishFailure
        ))]
    );
    fixture_sql(owner,5,"UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 second' WHERE message_id='published'").await?;
    let outbox5 = &outbox4;
    assert!(
        outbox5
            .claim_partition_heads(binding(5)?, two, deadline())
            .await
            .into_result()?
            .is_empty()
    );
    assert_eq!(
        status(&store5, &expired).await?,
        vec![MemberStatus::Blocked(BlockReason::DeadlineExpired)]
    );
    fixture_sql(owner,5,"SELECT * FROM rss_transactional_messaging.reclaim_published_bodies((extract(epoch FROM clock_timestamp())*1000000)::bigint,0,1024,1048576)").await?;
    let retained:bool=sqlx::query_scalar("SELECT payload IS NOT NULL FROM rss_transactional_messaging.outbox WHERE message_id='published'").fetch_one(owner).await?;
    assert!(
        retained,
        "blocked current DR retains body after original deadline"
    );
    fixture_sql(owner,5,"UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=(SELECT automatic_retry_deadline FROM public.dr_original) WHERE message_id='published'").await?;
    let completed = mixed_source_plan(owner).await?;
    committed(store5.apply(&completed, deadline()).await)?;
    fixture_sql(owner,6,"UPDATE rss_transactional_messaging.outbox SET envelope='{}' WHERE message_id='dr-corrupt-peer'").await?;
    let outbox6 = &outbox4;
    let claim = outbox6
        .claim_partition_heads(binding(6)?, two, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("head"))?;
    outbox6
        .settle(claim, OutboxSettlement::Published(()), deadline())
        .await
        .into_result()?;
    assert_eq!(
        status(&store5, &completed).await?,
        vec![
            MemberStatus::Blocked(BlockReason::SourceCorrupt),
            MemberStatus::Completed
        ]
    );
    let published:i64=sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox WHERE message_id IN ('dr-corrupt-peer','published') AND status='published'").fetch_one(owner).await?;
    assert_eq!(published, 2);
    let successor = outbox6
        .claim_partition_heads(binding(6)?, two, deadline())
        .await
        .into_result()?;
    assert_eq!(successor.len(), 1);
    let claim = successor
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("successor"))?;
    assert_eq!(
        PgOutboxStore::<()>::message(&claim)
            .envelope()
            .id()
            .as_str(),
        "old-lease"
    );
    outbox6
        .settle(claim, OutboxSettlement::Published(()), deadline())
        .await
        .into_result()?;
    let unchanged:bool=sqlx::query_scalar("SELECT o.status='published' AND o.envelope=r.envelope AND o.payload=r.payload AND o.fingerprint=r.fingerprint AND o.automatic_retry_deadline=r.automatic_retry_deadline FROM rss_transactional_messaging.outbox o CROSS JOIN public.dr_original r WHERE o.message_id='published'").fetch_one(owner).await?;
    assert!(unchanged);
    // Roll back the fixture's clock reversal so subsequent DR scenarios retain their source.
    let mut retired = owner.begin().await?;
    sqlx::query("SELECT set_config('rss.execution_epoch','6',true)")
        .execute(&mut *retired)
        .await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 day' WHERE message_id='published'").execute(&mut *retired).await?;
    sqlx::query("SELECT * FROM rss_transactional_messaging.reclaim_published_bodies((extract(epoch FROM clock_timestamp())*1000000)::bigint,0,1024,1048576)").execute(&mut *retired).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()+interval '1 day' WHERE message_id='published'").execute(&mut *retired).await?;
    let rejected=sqlx::query("SELECT rss_transactional_messaging.apply_dr(gen_random_uuid(),sha256('clock-reversal'::bytea),'database','{}',jsonb_build_array(jsonb_build_object('message',message_id,'fingerprint',encode(fingerprint,'hex'),'version',recovery_version)),6) FROM rss_transactional_messaging.outbox WHERE message_id='published'").execute(&mut *retired).await;
    assert!(
        matches!(rejected,Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("PZ004"))
    );
    retired.rollback().await?;
    r4.close().await;
    store3.close().await;
    store4.close().await;
    store5.close().await;
    Ok(())
}
