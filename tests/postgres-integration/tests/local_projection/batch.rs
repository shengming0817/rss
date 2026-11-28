//! Real batch capacity, partition ordering and partial results on the installed consumer role.
use super::*;
use rss_transactional_messaging::outbox::{OutboxRelayStore, OutboxSettlement};
use tokio::sync::Semaphore;

struct BatchEffect {
    entered: Arc<Semaphore>,
    release: Arc<Semaphore>,
    slow_release: Arc<Semaphore>,
}
impl PgConsumerEffect<Vec<u8>> for BatchEffect {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        self.entered.add_permits(1);
        let release = if message.id().as_str() == "batch-failure" {
            &self.slow_release
        } else {
            &self.release
        };
        release
            .acquire()
            .await
            .map_err(PgConsumerEffectFailure::handler_transient)?
            .forget();
        if message.id().as_str() == "batch-failure" {
            return Err(PgConsumerEffectFailure::handler_transient(
                std::io::Error::other("fixture failure"),
            ));
        }
        let id = message.id().as_str().to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.effect_a VALUES($1)")
                    .bind(id)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        Ok(TerminalDisposition::Succeeded)
    }
}
async fn append(f: &Fixture, entries: Vec<(String, String)>) -> anyhow::Result<()> {
    let writer = PgOutboxWriter::new(f.producer.clone(), domain()?);
    let messages = entries
        .into_iter()
        .map(|(id, partition)| {
            Ok(PendingMessage::new(message_partition(
                &id,
                "orders",
                Some(PartitionKey::parse(&partition)?),
            )?))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    committed(
        f.producer
            .local_tx_with_context(
                crate::execution(tenant(), 1),
                OperationDeadline::from_remaining(Duration::from_secs(30)),
                (writer, messages),
                |(writer, messages), tx| {
                    Box::pin(async move {
                        let partitions = messages
                            .iter()
                            .filter_map(|m| m.partition().cloned())
                            .collect::<Vec<_>>();
                        tx.prepare_outbox_partitions(&partitions).await?;
                        for message in messages.drain(..) {
                            writer.append(tx, message).await?;
                        }
                        Ok(())
                    })
                },
            )
            .await,
    )?;
    Ok(())
}

struct HealthyIngress;
impl IngressValidator<Vec<u8>> for HealthyIngress {
    fn validate(
        &self,
        c: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        assert!(c.message().id().as_str().starts_with("quarantine-healthy"));
        Validator.validate(c)
    }
}

pub(super) async fn corrupt_heads(f: &Fixture) -> anyhow::Result<()> {
    let entries = [
        ("quarantine-envelope", "quarantine-a"),
        ("quarantine-next-a", "quarantine-a"),
        ("quarantine-digest", "quarantine-b"),
        ("quarantine-next-b", "quarantine-b"),
        ("quarantine-healthy", "quarantine-c"),
    ];
    append(
        f,
        entries
            .into_iter()
            .map(|(id, part)| (id.into(), part.into()))
            .collect(),
    )
    .await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET envelope='{}' WHERE message_id='quarantine-envelope'").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET fingerprint=decode(repeat('bb',32),'hex') WHERE message_id='quarantine-digest'").execute(&f.owner).await?;
    let binding = crate::execution(tenant(), 1);
    let limit = NonZeroUsize::try_from(3usize)?;
    for restarted in [false, true] {
        let worker = Arc::new(
            PgRuntime::connect_consumer(
                f.config.clone().with_pool_limits(0, 4),
                Timer::new(),
                fence_fixture::storage(),
            )
            .await?,
        );
        let projection = Fixture::projection_on(
            worker.clone(),
            Effect {
                gate: None,
                reject: false,
                fail: false,
            },
        )
        .await?;
        if restarted {
            f.append("quarantine-healthy-new", "orders").await?;
        }
        let batch = projection
            .project_batch(
                binding,
                &HealthyIngress,
                limit,
                deadline(),
                Duration::from_secs(5),
            )
            .await?;
        use futures::{Stream, StreamExt};
        let expected = if restarted { 1 } else { 3 };
        assert_eq!(batch.size_hint(), (expected, Some(expected)));
        let items = batch.collect::<Vec<_>>().await;
        assert_eq!(items.len(), expected);
        for item in items {
            assert_eq!(item.tenant_id(), tenant());
            match item.message_id().as_str() {
                "quarantine-healthy" | "quarantine-healthy-new" => {
                    committed_projection(item.into_outcome()?)?;
                }
                "quarantine-envelope" | "quarantine-digest" => assert!(matches!(
                    item.into_outcome()?,
                    PgProjectionOutcome::SourceCorrupt
                )),
                _ => anyhow::bail!("unexpected source"),
            }
        }
        worker.close().await;
    }
    for id in ["quarantine-healthy", "quarantine-healthy-new"] {
        assert_eq!(
            f.state(id).await?,
            (1, 1, Some("succeeded".into()), "published".into())
        );
    }
    for id in ["quarantine-envelope", "quarantine-digest"] {
        assert_eq!(f.state(id).await?, (0, 0, None, "dead_letter".into()));
    }
    for id in ["quarantine-next-a", "quarantine-next-b"] {
        assert_eq!(f.state(id).await?, (0, 0, None, "pending".into()));
    }
    let retained: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox
        WHERE source_corrupt AND partition_head AND lease_token IS NULL AND lease_until IS NULL AND payload=convert_to('frozen-source','UTF8')
          AND ((message_id='quarantine-envelope' AND envelope='{}') OR (message_id='quarantine-digest' AND fingerprint=decode(repeat('bb',32),'hex')))").fetch_one(&f.owner).await?;
    assert_eq!(retained, 2);
    Ok(())
}

pub(super) async fn run(f: &Fixture) -> anyhow::Result<()> {
    Box::pin(concurrent_heads(f)).await?;
    Box::pin(independent_deadline(f)).await?;
    Box::pin(mixed_unknown(f)).await?;
    Box::pin(above_old_limit(f)).await
}
#[allow(
    clippy::cognitive_complexity,
    reason = "Keep the provider scenario and its ordered durable assertions together."
)]
async fn concurrent_heads(f: &Fixture) -> anyhow::Result<()> {
    append(
        f,
        vec![
            ("batch-first".into(), "batch-shared".into()),
            ("batch-next".into(), "batch-shared".into()),
            ("batch-failure".into(), "batch-other".into()),
        ],
    )
    .await?;
    let entered = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let slow_release = Arc::new(Semaphore::new(0));
    let worker = Arc::new(
        PgRuntime::connect_consumer(
            f.config.clone().with_pool_limits(0, 3),
            Timer::new(),
            fence_fixture::storage(),
        )
        .await?,
    );
    let capture = PgRecoveryCapture::new(worker.clone(), Arc::new(Key(1)), deadline()).await?;
    let projection = Arc::new(
        PgLocalProjection::new(
            capture,
            group()?,
            domain()?,
            BatchEffect {
                entered: entered.clone(),
                release: release.clone(),
                slow_release: slow_release.clone(),
            },
            DeliveryBudget::new(
                Duration::from_secs(30),
                Duration::from_secs(5),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )?,
            LeaseRenewalPolicy::from_ttl(Duration::from_secs(30))?,
            deadline(),
        )
        .await?,
    );
    let limit = NonZeroUsize::try_from(70usize)?;
    let (completed, mut results) = tokio::sync::mpsc::channel(2);
    let task = tokio::spawn({
        let projection = projection.clone();
        async move {
            use futures::StreamExt;
            let stream = projection
                .project_batch(
                    crate::execution(crate::fixture_tenant(), 1),
                    &Validator,
                    limit,
                    deadline(),
                    Duration::from_secs(5),
                )
                .await?;
            assert_eq!(futures::Stream::size_hint(&stream), (2, Some(2)));
            futures::pin_mut!(stream);
            while let Some(item) = stream.next().await {
                completed
                    .send(item)
                    .await
                    .map_err(|_| anyhow::anyhow!("receiver closed"))?;
            }
            Ok::<_, anyhow::Error>(())
        }
    });
    // This runtime has exactly two projection slots; both events must enter before release.
    tokio::time::timeout(Duration::from_secs(2), entered.acquire_many(2))
        .await??
        .forget();
    assert_eq!(f.state("batch-next").await?.3, "pending");
    release.add_permits(1);
    let first = tokio::time::timeout(Duration::from_secs(2), results.recv())
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing fast result"))?;
    assert_eq!(first.message_id().as_str(), "batch-first");
    assert_eq!(first.tenant_id(), tenant());
    assert_eq!(attempt_status(first.into_outcome()?)?, Status::Committed);
    assert!(!task.is_finished(), "slow sibling remains blocked");
    assert_eq!(f.state("batch-failure").await?.0, 0);
    // Reuse the completed slot while the first stream still drives its blocked sibling.
    release.add_permits(1);
    let refill = tokio::time::timeout(
        Duration::from_secs(2),
        collect_batch(projection.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        )),
    )
    .await??;
    assert_eq!(refill.len(), 1);
    assert_eq!(refill[0].message_id().as_str(), "batch-next");
    committed_projection(only(refill)?)?;
    assert!(
        !task.is_finished(),
        "refill must not wait for the slow sibling"
    );
    slow_release.add_permits(1);
    let slow = tokio::time::timeout(Duration::from_secs(2), results.recv())
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing slow result"))?;
    assert_eq!(slow.message_id().as_str(), "batch-failure");
    assert_eq!(
        attempt_status(slow.into_outcome()?)?,
        Status::HandlerTransient
    );
    task.await??;
    assert_eq!(f.state("batch-first").await?.0, 1);
    assert_eq!(f.state("batch-next").await?.0, 1);
    drop(projection);
    worker.close().await;
    // Resolve the intentional failed fixture without leaving work for unrelated single-event scenarios.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='resolved',lease_token=NULL,lease_until=NULL WHERE message_id='batch-failure'")
        .execute(&f.owner).await?;
    Ok(())
}
async fn above_old_limit(f: &Fixture) -> anyhow::Result<()> {
    append(
        f,
        (0..70)
            .map(|n| (format!("wide-{n}"), format!("wide-{n}")))
            .collect(),
    )
    .await?;
    let outbox = PgOutboxStore::<()>::new(
        f.worker.clone(),
        domain()?,
        DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )?,
    )?;
    let batch = outbox
        .claim_partition_heads(
            crate::execution(crate::fixture_tenant(), 1),
            NonZeroUsize::try_from(70usize)?,
            deadline(),
        )
        .await?;
    assert_eq!(
        batch.len(),
        70,
        "one provider call must accept a caller capacity above 64"
    );
    for claim in batch {
        outbox
            .settle(claim, OutboxSettlement::Published(()), deadline())
            .await?;
    }
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "Keep the provider scenario and its ordered durable assertions together."
)]
pub(super) async fn history_and_policy(f: &Fixture) -> anyhow::Result<()> {
    append(
        f,
        (0..1500)
            .map(|n| (format!("history-{n}"), "history-hot".to_owned()))
            .collect(),
    )
    .await?;
    // These valid producer-authored rows represent a terminal history, then one current head.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published' WHERE message_id LIKE 'history-%'")
        .execute(&f.owner).await?;
    append(
        f,
        vec![
            ("history-head".into(), "history-hot".into()),
            ("history-tail".into(), "history-hot".into()),
        ],
    )
    .await?;
    // Explain the installed candidate definition as the claim function's effective role. SQL
    // functions with SET search_path otherwise hide their inner plan behind Function Scan.
    let body: String = sqlx::query_scalar("SELECT prosrc FROM pg_proc WHERE oid='rss_transactional_messaging.outbox_candidates(uuid,text,timestamptz,timestamptz,integer)'::regprocedure")
        .fetch_one(&f.owner).await?;
    let explain = format!(
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {}",
        body.replace("p_tenant", "$1::uuid")
            .replace("p_domain", "$2")
            .replace("p_after", "NULL::timestamptz")
            .replace("p_through", "statement_timestamp()")
            .replace("p_take", "NULL::integer")
    );
    let mut connection = f.owner.acquire().await?;
    sqlx::query("SET ROLE rss_tmsg_relay")
        .execute(&mut *connection)
        .await?;
    sqlx::query("SET search_path=pg_catalog,rss_transactional_messaging,pg_temp")
        .execute(&mut *connection)
        .await?;
    let plan: serde_json::Value = sqlx::query_scalar(sqlx::AssertSqlSafe(explain))
        .bind(tenant().to_string())
        .bind("orders")
        .fetch_one(&mut *connection)
        .await?;
    fn examined_outbox(plan: &serde_json::Value) -> f64 {
        let own = if plan["Relation Name"] == "outbox" {
            (plan["Actual Rows"].as_f64().unwrap_or(0.0)
                + plan["Rows Removed by Filter"].as_f64().unwrap_or(0.0))
                * plan["Actual Loops"].as_f64().unwrap_or(1.0)
        } else {
            0.0
        };
        own + plan["Plans"]
            .as_array()
            .map(|children| children.iter().map(examined_outbox).sum::<f64>())
            .unwrap_or(0.0)
    }
    assert!(
        examined_outbox(&plan[0]["Plan"]) < 1500.0,
        "candidate query must not traverse the terminal history: {plan}"
    );
    println!("installed candidate plan: {plan}");
    sqlx::query("RESET ROLE").execute(&mut *connection).await?;
    drop(connection);
    let projection = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: false,
        })
        .await?;
    let items = collect_batch(projection.project_batch(
        crate::execution(crate::fixture_tenant(), 1),
        &Validator,
        NonZeroUsize::try_from(8usize)?,
        deadline(),
        Duration::from_secs(5),
    ))
    .await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].message_id().as_str(), "history-head");
    assert_eq!(
        committed_projection(only(items)?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    let items = collect_batch(projection.project_batch(
        crate::execution(crate::fixture_tenant(), 1),
        &Validator,
        NonZeroUsize::MIN,
        deadline(),
        Duration::from_secs(5),
    ))
    .await?;
    assert_eq!(
        committed_projection(only(items)?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    let mut connection = f.raw_worker.acquire().await?;
    let plan:Vec<(String,)> = sqlx::query_as("EXPLAIN (ANALYZE, BUFFERS) SELECT seq FROM rss_transactional_messaging.outbox WHERE domain='orders'")
        .fetch_all(&mut *connection).await?;
    let plan = plan
        .into_iter()
        .map(|(line,)| line)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        plan.contains("InitPlan"),
        "consumer scope must be evaluated once per statement: {plan}"
    );
    println!("consumer-scope plan: {plan}");
    Ok(())
}

async fn independent_deadline(f: &Fixture) -> anyhow::Result<()> {
    append(f, vec![("batch-budget".into(), "batch-budget".into())]).await?;
    let gate = Gate::default();
    let projection = f
        .projection(Effect {
            gate: Some(gate.clone()),
            reject: false,
            fail: false,
        })
        .await?;
    let slots = Arc::new(Semaphore::new(2));
    let mut reserved = vec![
        slots.clone().try_acquire_owned()?,
        slots.clone().try_acquire_owned()?,
    ];
    let task = tokio::spawn(async move {
        use futures::{Stream, StreamExt};
        let mut batch = projection
            .project_batch(
                crate::execution(tenant(), 1),
                &Validator,
                NonZeroUsize::try_from(reserved.len())?,
                OperationDeadline::from_remaining(Duration::from_secs(1)),
                Duration::from_secs(5),
            )
            .await?;
        assert_eq!(batch.size_hint(), (1, Some(1)));
        reserved.truncate(
            batch
                .size_hint()
                .1
                .ok_or_else(|| anyhow::anyhow!("missing upper bound"))?,
        );
        let item = batch
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("missing projected item"))?;
        assert_eq!(batch.size_hint(), (0, Some(0)));
        Ok::<_, anyhow::Error>(item)
    });
    tokio::time::timeout(Duration::from_secs(2), gate.entered.notified()).await?;
    // Another tenant uses the surplus reservation before the first effect can finish.
    let other = rss_request_context::TenantId::parse("22222222-2222-2222-2222-222222222222")?;
    let other_permit = slots.clone().try_acquire_owned()?;
    assert_eq!(slots.available_permits(), 0);
    project_other_tenant(f, other).await?;
    drop(other_permit);
    assert_eq!(slots.available_permits(), 1);
    // Expire the claim budget while the independent effect is deliberately paused.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    gate.resume.notify_one();
    assert_eq!(
        committed_projection(task.await??.into_outcome()?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(slots.available_permits(), 2);
    Ok(())
}
async fn project_other_tenant(
    f: &Fixture,
    other: rss_request_context::TenantId,
) -> anyhow::Result<()> {
    let other_projection = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: false,
        })
        .await?;
    let empty = other_projection
        .project_batch(
            crate::execution(other, 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(futures::Stream::size_hint(&empty), (0, Some(0)));
    drop(empty);
    let template = message("short-batch-other", "orders")?;
    let metadata = template.metadata();
    let other_message = MessageEnvelope::new(
        template.id().clone(),
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                other,
                metadata.occurred_at(),
                metadata.domain().clone(),
                metadata.route().clone(),
                metadata.contract().clone(),
            ),
            MessageMetadataExtensions::new(None, None, None, Default::default()),
        ),
        b"second tenant".to_vec(),
    );
    let mut tx = f.owner.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(other.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT rss_transactional_messaging.append_outbox($1,$2)")
        .bind(other_message.canonical_bytes())
        .bind(serde_json::json!({"trace":null,"tenant_authority":null}))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let done = collect_batch(other_projection.project_batch(
        crate::execution(other, 1),
        &Validator,
        NonZeroUsize::MIN,
        deadline(),
        Duration::from_secs(5),
    ))
    .await?;
    committed_projection(only(done)?)?;
    Ok(())
}
async fn mixed_unknown(f: &Fixture) -> anyhow::Result<()> {
    append(
        f,
        (0..3)
            .map(|n| (format!("batch-unknown-{n}"), format!("batch-unknown-{n}")))
            .collect(),
    )
    .await?;
    let p = f
        .projection(Effect {
            gate: None,
            reject: false,
            fail: false,
        })
        .await?;
    let entered = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    p.inject_next_projection_fault(PgTransactionFault::CommitUnknownAfterAck, {
        let entered = entered.clone();
        let resume = resume.clone();
        async move {
            entered.notify_one();
            resume.notified().await;
        }
    })?;
    let capacity = NonZeroUsize::try_from(3usize)?;
    let projection = &p;
    let project = async move {
        collect_batch(projection.project_batch(
            crate::execution(crate::fixture_tenant(), 1),
            &Validator,
            capacity,
            deadline(),
            Duration::from_secs(5),
        ))
        .await
    };
    let siblings = async {
        entered.notified().await;
        // The target has taken its fault but cannot acquire a connection. Other events must
        // finish their source/Inbox/effect transactions without stealing that fault.
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.effect_a WHERE id LIKE 'batch-unknown-%'",
            )
            .fetch_one(&f.owner)
            .await?;
            if count == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        resume.notify_one();
        Ok::<(), anyhow::Error>(())
    };
    let (batch, siblings) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(project, siblings)
    })
    .await?;
    siblings?;
    let batch = batch?;
    assert_eq!(batch.len(), 3);
    let mut unknown = 0;
    for item in batch {
        let id = item.message_id().as_str().to_owned();
        let (outcome, recovery) = projection_attempt(item.into_outcome()?)?.into_parts();
        match outcome.status() {
            Status::CommitUnknown => {
                unknown += 1;
                assert!(p.resolve(&recovery, deadline()).await?.is_some());
            }
            status => assert_eq!(status, Status::Committed),
        }
        assert_eq!(f.state(&id).await?.0, 1);
    }
    assert_eq!(
        unknown, 1,
        "one event retains its uncertain acknowledgement independently"
    );
    Ok(())
}

async fn index_admission(f: &Fixture) -> anyhow::Result<()> {
    for name in [
        "outbox_unfinished_partition",
        "outbox_one_head",
        "outbox_pending_due",
        "outbox_lease_due",
        "outbox_stale_retry",
        "outbox_publishing_retry",
        "outbox_published_body",
    ] {
        let original:String=sqlx::query_scalar("SELECT indexdef FROM pg_indexes WHERE schemaname='rss_transactional_messaging' AND indexname=$1").bind(name).fetch_one(&f.owner).await?;
        let drop = format!("DROP INDEX rss_transactional_messaging.{name}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(drop))
            .execute(&f.owner)
            .await?;
        let result =
            PgRuntime::connect_consumer(f.config.clone(), Timer::new(), fence_fixture::storage())
                .await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(original))
            .execute(&f.owner)
            .await?;
        assert!(result.is_err(), "missing head index must reject admission");
    }
    Ok(())
}

pub(super) async fn head_admission(f: &Fixture) -> anyhow::Result<()> {
    index_admission(f).await?;
    scan_admission(f).await?;
    for (signature, before, after) in [
        (
            "rss_transactional_messaging.outbox_candidates(uuid,text,timestamptz,timestamptz,integer)",
            "d.operation_id AS dr_operation",
            "NULL::uuid AS dr_operation",
        ),
        (
            "rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint)",
            "FOR UPDATE SKIP LOCKED",
            "FOR UPDATE",
        ),
    ] {
        let original: String = sqlx::query_scalar("SELECT pg_get_functiondef($1::regprocedure)")
            .bind(signature)
            .fetch_one(&f.owner)
            .await?;
        assert!(original.contains(before));
        sqlx::raw_sql(sqlx::AssertSqlSafe(original.replace(before, after)))
            .execute(&f.owner)
            .await?;
        let result =
            PgRuntime::connect_consumer(f.config.clone(), Timer::new(), fence_fixture::storage())
                .await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(original))
            .execute(&f.owner)
            .await?;
        assert!(
            result.is_err(),
            "changed claim/candidate semantics must reject admission"
        );
    }
    let restored =
        PgRuntime::connect_consumer(f.config.clone(), Timer::new(), fence_fixture::storage())
            .await?;
    restored.close().await;
    Ok(())
}

async fn scan_admission(f: &Fixture) -> anyhow::Result<()> {
    sqlx::raw_sql("CREATE ROLE scan_excess NOLOGIN; GRANT scan_excess TO projection_worker WITH INHERIT FALSE, SET TRUE;").execute(&f.owner).await?;
    for (damage, repair) in [
        (
            "REVOKE SELECT ON rss_transactional_messaging.outbox_scan FROM rss_tmsg_relay",
            "GRANT SELECT ON rss_transactional_messaging.outbox_scan TO rss_tmsg_relay",
        ),
        (
            "REVOKE INSERT ON rss_transactional_messaging.outbox_scan FROM rss_tmsg_relay",
            "GRANT INSERT ON rss_transactional_messaging.outbox_scan TO rss_tmsg_relay",
        ),
        (
            "REVOKE UPDATE ON rss_transactional_messaging.outbox_scan FROM rss_tmsg_relay",
            "GRANT UPDATE ON rss_transactional_messaging.outbox_scan TO rss_tmsg_relay",
        ),
        (
            "REVOKE DELETE ON rss_transactional_messaging.outbox_scan FROM rss_tmsg_relay",
            "GRANT DELETE ON rss_transactional_messaging.outbox_scan TO rss_tmsg_relay",
        ),
        (
            "ALTER TABLE rss_transactional_messaging.outbox_scan DROP CONSTRAINT outbox_scan_pkey",
            "ALTER TABLE rss_transactional_messaging.outbox_scan ADD PRIMARY KEY(tenant_id,domain)",
        ),
        (
            "ALTER TABLE rss_transactional_messaging.outbox_scan RENAME CONSTRAINT outbox_scan_pkey TO moved_scan_key",
            "ALTER TABLE rss_transactional_messaging.outbox_scan RENAME CONSTRAINT moved_scan_key TO outbox_scan_pkey",
        ),
        (
            "ALTER TABLE rss_transactional_messaging.outbox_scan ALTER COLUMN lane DROP NOT NULL",
            "ALTER TABLE rss_transactional_messaging.outbox_scan ALTER COLUMN lane SET NOT NULL",
        ),
        (
            "CREATE POLICY bypass_scan ON rss_transactional_messaging.outbox_scan USING(true)",
            "DROP POLICY bypass_scan ON rss_transactional_messaging.outbox_scan",
        ),
        (
            "GRANT SELECT ON rss_transactional_messaging.outbox_scan TO projection_worker",
            "REVOKE SELECT ON rss_transactional_messaging.outbox_scan FROM projection_worker",
        ),
        (
            "GRANT SELECT(domain) ON rss_transactional_messaging.outbox_scan TO scan_excess",
            "REVOKE SELECT(domain) ON rss_transactional_messaging.outbox_scan FROM scan_excess",
        ),
    ] {
        sqlx::raw_sql(damage).execute(&f.owner).await?;
        let result =
            PgRuntime::connect_consumer(f.config.clone(), Timer::new(), fence_fixture::storage())
                .await;
        sqlx::raw_sql(repair).execute(&f.owner).await?;
        assert!(result.is_err(), "scan contract damage admitted: {damage}");
    }
    sqlx::query("REVOKE scan_excess FROM projection_worker")
        .execute(&f.owner)
        .await?;
    Ok(())
}
