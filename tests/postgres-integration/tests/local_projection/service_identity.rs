//! Service-wide SQL authority retains exact local receipt identity.
use super::*;

pub(super) async fn receipt_matches(
    f: &Fixture,
    id: &str,
    domain: &str,
    group: &str,
) -> anyhow::Result<()> {
    let matched: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id) WHERE o.tenant_id=$1::uuid AND o.message_id=$2 AND o.domain=$3 AND i.consumer_group=$4 AND o.projected_group=i.consumer_group AND o.fingerprint=i.fingerprint AND o.status='published' AND i.disposition='succeeded'")
        .bind(tenant().to_string()).bind(id).bind(domain).bind(group).fetch_one(&f.owner).await?;
    assert_eq!(matched, 1);
    Ok(())
}

pub(super) async fn multiple_domains(f: &Fixture) -> anyhow::Result<()> {
    let routes = [
        ("service-orders", "service.orders", "orders-reader"),
        ("service-billing", "service.billing", "billing-reader"),
    ];
    let mut projections = Vec::new();
    for (id, domain, group) in routes {
        Fixture::append_on(&f.worker, id, domain).await?;
        projections.push(
            Fixture::projection_for(
                f.worker.clone(),
                Effect {
                    gate: None,
                    reject: false,
                    fail: false,
                },
                MessagingDomain::parse(domain)?,
                ConsumerGroup::parse(group)?,
            )
            .await?,
        );
    }
    settlement_denied(f, &projections[0], routes[0].0).await?;
    // Both handles coexist and use exactly the same runtime, with distinct receipt groups.
    for (p, (id, domain, group)) in projections.iter().zip(routes) {
        let batch = collect_batch(p.project_batch(
            execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?;
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].message_id().as_str(), id);
        assert_eq!(
            committed_projection(only(batch)?)?.disposition(),
            TerminalDisposition::Succeeded
        );
        receipt_matches(f, id, domain, group).await?;
        assert!(
            collect_batch(p.project_batch(
                execution(tenant(), 1),
                &Validator,
                NonZeroUsize::MIN,
                deadline(),
                Duration::from_secs(5),
            ))
            .await?
            .is_empty()
        );
        let effects: (i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM public.effect_a WHERE id=$1),(SELECT count(*) FROM public.effect_b WHERE id=$1)")
            .bind(id).fetch_one(&f.owner).await?;
        assert_eq!(effects, (1, 1));
    }
    Ok(())
}

async fn settlement_denied(
    f: &Fixture,
    p: &PgLocalProjection<Effect, Key>,
    id: &str,
) -> anyhow::Result<()> {
    sqlx::raw_sql("REVOKE EXECUTE ON FUNCTION rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) FROM projection_worker").execute(&f.owner).await?;
    let batch = collect_batch(p.project_batch(
        execution(tenant(), 1),
        &Validator,
        NonZeroUsize::MIN,
        deadline(),
        Duration::from_secs(5),
    ))
    .await?;
    let (outcome, _, cleanup) = projection_attempt(only(batch)?)?.into_parts();
    assert!(cleanup.is_none());
    assert_eq!(
        outcome.fold(|_| None, |_| None, Some, || None, || None, || None),
        Some(FailureClass::PermissionDenied)
    );
    let state: (i64,i64,bool,String) = sqlx::query_as("SELECT (SELECT count(*) FROM public.effect_a WHERE id=$1),(SELECT count(*) FROM public.effect_b WHERE id=$1),i.disposition IS NULL,o.status FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id) WHERE o.message_id=$1").bind(id).fetch_one(&f.owner).await?;
    assert_eq!(state, (0, 0, true, "publishing".to_owned()));
    sqlx::raw_sql("GRANT EXECUTE ON FUNCTION rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO projection_worker").execute(&f.owner).await?;
    // Advance the two durable leases to expiry so the normal projection retries this identity.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id=$1").bind(id).execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp() WHERE message_id=$1").bind(id).execute(&f.owner).await?;
    Ok(())
}

pub(super) async fn broker_receipt(f: &Fixture) -> anyhow::Result<()> {
    let id = "broker-receipt";
    f.append(id, "broker-evidence").await?;
    let original = rss_transactional_messaging::outbox::OutboxMessage::new(
        execution(tenant(), 1),
        &PendingMessage::new(message(id, "broker-evidence")?),
    );
    let p = Fixture::projection_for(
        f.worker.clone(),
        Effect {
            gate: None,
            reject: false,
            fail: false,
        },
        MessagingDomain::parse("broker-evidence")?,
        group()?,
    )
    .await?;
    publish_without_inbox(f, &p, &original).await?;
    p.inject_next_projection_fault(
        PgTransactionFault::CommitUnknownAfterAck,
        std::future::ready(()),
    )?;
    let pending = uncertain_projection(only(
        collect_batch(p.project_batch(
            execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )?)?;
    assert!(p.resolve(&pending, deadline()).await?.is_some());
    message_goal_matches(f, &p, &original).await?;
    settle_as_broker(f, id).await?;
    assert!(p.resolve(&pending, deadline()).await?.is_none());
    assert!(p.resolve_message(&original, deadline()).await?.is_none());
    assert_eq!(
        f.state(id).await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    Ok(())
}

async fn publish_without_inbox(
    f: &Fixture,
    p: &PgLocalProjection<Effect, Key>,
    original: &rss_transactional_messaging::outbox::OutboxMessage,
) -> anyhow::Result<()> {
    let id = original.id.as_str();
    // The installed consumer can publish through a normal relay without executing this Inbox.
    let broker = PgOutboxStore::<()>::new(
        f.worker.clone(),
        MessagingDomain::parse("broker-evidence")?,
        DeliveryBudget::new(
            Duration::from_secs(2),
            Duration::from_millis(400),
            Duration::from_millis(400),
            Duration::from_millis(400),
        )?,
    )?;
    let claim = broker
        .claim_partition_heads(execution(tenant(), 1), NonZeroUsize::MIN, deadline())
        .await
        .into_result()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("broker claim"))?;
    broker
        .settle(
            claim,
            rss_transactional_messaging::outbox::OutboxSettlement::Published(()),
            deadline(),
        )
        .await
        .into_result()?;
    assert_eq!(f.state(id).await?, (0, 0, None, "published".into()));
    assert!(p.resolve_message(original, deadline()).await?.is_none());
    // Reopen only this fixture message, then execute the actual local projection.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(id).execute(&f.owner).await?;
    Ok(())
}

async fn message_goal_matches(
    f: &Fixture,
    p: &PgLocalProjection<Effect, Key>,
    original: &rss_transactional_messaging::outbox::OutboxMessage,
) -> anyhow::Result<()> {
    assert_eq!(
        p.resolve_message(original, deadline())
            .await?
            .ok_or_else(|| anyhow::anyhow!("exact local goal"))?
            .disposition(),
        TerminalDisposition::Succeeded
    );
    let mut changed = original.clone();
    changed.fingerprint = MessageFingerprint::from_bytes([0; 32]);
    assert!(p.resolve_message(&changed, deadline()).await.is_err());
    let other = Fixture::projection_for(
        f.worker.clone(),
        Effect {
            gate: None,
            reject: false,
            fail: false,
        },
        original.domain.clone(),
        ConsumerGroup::parse("other-group")?,
    )
    .await?;
    assert!(other.resolve_message(original, deadline()).await?.is_none());
    Ok(())
}

async fn settle_as_broker(f: &Fixture, id: &str) -> anyhow::Result<()> {
    // Reopen only this fixture source; its original matching Inbox fact remains durable.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(id).execute(&f.owner).await?;
    let mut tx = f.raw_worker.begin().await?;
    let claim: (i64, String, i64) = sqlx::query_as("SELECT seq,lease_token::text,(extract(epoch FROM lease_until)*1000000)::bigint FROM rss_transactional_messaging.claim_outbox($1::uuid,'broker-evidence',1,64,60000)")
        .bind(tenant().to_string()).fetch_one(&mut *tx).await?;
    reject_mismatched_receipts(&mut tx, &claim).await?;
    for (group, valid) in [
        (String::new(), false),
        ("x".repeat(256), false),
        ("é".repeat(128), false),
        ("group\n".into(), false),
        ("group\u{7f}".into(), false),
        ("x".repeat(255), true),
        (format!("{}x", "é".repeat(127)), true),
        ("\u{85}".into(), true),
    ] {
        check_group_identity(&mut tx, &claim, &group, valid).await?;
    }
    let result: String = sqlx::query_scalar("SELECT rss_transactional_messaging.settle_outbox($1::uuid,$2,$3::uuid,$4,'published',NULL,NULL)")
        .bind(tenant().to_string()).bind(claim.0).bind(&claim.1).bind(claim.2).fetch_one(&mut *tx).await?;
    assert_eq!(result, "settled");
    tx.commit().await?;
    let ordinary: bool = sqlx::query_scalar("SELECT status='published' AND projected_group IS NULL FROM rss_transactional_messaging.outbox WHERE message_id=$1")
        .bind(id).fetch_one(&f.owner).await?;
    assert!(ordinary);
    Ok(())
}

async fn reject_mismatched_receipts(
    tx: &mut sqlx::PgConnection,
    claim: &(i64, String, i64),
) -> anyhow::Result<()> {
    for (disposition, group, damage, code) in [
        ("local_succeeded", None, None, "22023"),
        ("local_succeeded", Some("other-group"), None, "PZ005"),
        ("local_rejected", Some("projection"), None, "PZ005"),
        (
            "local_succeeded",
            Some("projection"),
            Some(
                "UPDATE rss_transactional_messaging.inbox SET fingerprint=decode(repeat('00',32),'hex') WHERE message_id='broker-receipt'",
            ),
            "PZ005",
        ),
        ("published", Some("projection"), None, "22023"),
    ] {
        sqlx::query("SAVEPOINT receipt_check")
            .execute(&mut *tx)
            .await?;
        if let Some(sql) = damage {
            sqlx::query(sql).execute(&mut *tx).await?;
        }
        let result = sqlx::query(
            "SELECT rss_transactional_messaging.settle_outbox($1::uuid,$2,$3::uuid,$4,$5,NULL,$6)",
        )
        .bind(tenant().to_string())
        .bind(claim.0)
        .bind(&claim.1)
        .bind(claim.2)
        .bind(disposition)
        .bind(group)
        .execute(&mut *tx)
        .await;
        let error = result
            .err()
            .ok_or_else(|| anyhow::anyhow!("mismatched local receipt was accepted"))?;
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some(code)
        );
        sqlx::query("ROLLBACK TO SAVEPOINT receipt_check")
            .execute(&mut *tx)
            .await?;
        sqlx::query("RELEASE SAVEPOINT receipt_check")
            .execute(&mut *tx)
            .await?;
    }
    for lease in [None, Some(claim.2 - 1)] {
        let stale: String = sqlx::query_scalar("SELECT rss_transactional_messaging.settle_outbox($1::uuid,$2,$3::uuid,$4,'local_succeeded',NULL,'projection')")
            .bind(tenant().to_string()).bind(claim.0).bind(&claim.1).bind(lease).fetch_one(&mut *tx).await?;
        assert_eq!(stale, "lost_lease");
        unchanged_claim(tx, claim).await?;
    }
    Ok(())
}

async fn unchanged_claim(
    tx: &mut sqlx::PgConnection,
    claim: &(i64, String, i64),
) -> anyhow::Result<()> {
    let unchanged: bool = sqlx::query_scalar("SELECT status='publishing' AND projected_group IS NULL AND lease_token=$2::uuid AND (extract(epoch FROM lease_until)*1000000)::bigint=$3 FROM rss_transactional_messaging.outbox WHERE seq=$1")
        .bind(claim.0).bind(&claim.1).bind(claim.2).fetch_one(tx).await?;
    assert!(unchanged);
    Ok(())
}

async fn check_group_identity(
    tx: &mut sqlx::PgConnection,
    claim: &(i64, String, i64),
    group: &str,
    valid: bool,
) -> anyhow::Result<()> {
    assert_eq!(ConsumerGroup::parse(group).is_ok(), valid);
    sqlx::query("SAVEPOINT group_identity")
        .execute(&mut *tx)
        .await?;
    // Native SQL can author this otherwise matching terminal Inbox row.
    sqlx::query("UPDATE rss_transactional_messaging.inbox SET consumer_group=$1 WHERE message_id='broker-receipt'")
        .bind(group).execute(&mut *tx).await?;
    let result = sqlx::query_scalar::<_, String>("SELECT rss_transactional_messaging.settle_outbox($1::uuid,$2,$3::uuid,$4,'local_succeeded',NULL,$5)")
        .bind(tenant().to_string()).bind(claim.0).bind(&claim.1).bind(claim.2).bind(group).fetch_one(&mut *tx).await;
    if valid {
        assert_eq!(
            result.map_err(|error| anyhow::anyhow!("valid consumer group {group:?}: {error}"))?,
            "settled"
        );
        let marker: String = sqlx::query_scalar("SELECT projected_group FROM rss_transactional_messaging.outbox WHERE seq=$1 AND status='published'")
            .bind(claim.0).fetch_one(&mut *tx).await?;
        assert_eq!(marker, group);
    } else {
        let error = result
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid consumer group was accepted"))?;
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("22023")
        );
    }
    sqlx::query("ROLLBACK TO SAVEPOINT group_identity")
        .execute(&mut *tx)
        .await?;
    sqlx::query("RELEASE SAVEPOINT group_identity")
        .execute(&mut *tx)
        .await?;
    unchanged_claim(tx, claim).await
}
