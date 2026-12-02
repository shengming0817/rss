//! Consumer/RLS evidence for hot partitions, capacity locks and complete drain latency.
use super::*;
use rss_request_context::Clock;
use rss_transactional_messaging::outbox::{OutboxRelayStore, OutboxSettlement};

async fn append(
    f: &Fixture,
    prefix: &str,
    start: usize,
    count: usize,
    partitions: usize,
) -> anyhow::Result<()> {
    append_at_epoch(f, prefix, start, count, partitions, 1).await
}

async fn append_at_epoch(
    f: &Fixture,
    prefix: &str,
    start: usize,
    count: usize,
    partitions: usize,
    epoch: i64,
) -> anyhow::Result<()> {
    for base in (start..start + count).step_by(500) {
        let end = (base + 500).min(start + count);
        let messages = (base..end)
            .map(|n| {
                let partition = if partitions == 0 {
                    None
                } else {
                    Some(PartitionKey::parse(&format!(
                        "{prefix}-partition-{}",
                        n % partitions
                    ))?)
                };
                Ok(PendingMessage::new(message_partition(
                    &format!("{prefix}-{n}"),
                    "orders",
                    partition,
                )?))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let writer = PgOutboxWriter::new(f.producer.clone(), domain()?);
        committed(
            f.producer
                .local_tx_with_context(
                    crate::execution(tenant(), epoch),
                    OperationDeadline::from_remaining(Duration::from_secs(60)),
                    (writer, messages),
                    |(writer, messages), tx| {
                        Box::pin(async move {
                            tx.prepare_outbox_partitions(
                                &messages
                                    .iter()
                                    .filter_map(|m| m.partition().cloned())
                                    .collect::<Vec<_>>(),
                            )
                            .await?;
                            for message in messages.drain(..) {
                                writer.append(tx, message).await?;
                            }
                            Ok(())
                        })
                    },
                )
                .await,
        )?;
    }
    Ok(())
}

pub(super) async fn full_drain(f: &Fixture) -> anyhow::Result<()> {
    append(f, "scale-history", 0, 30_000, 100).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published' WHERE message_id LIKE 'scale-history-%'").execute(&f.owner).await?;
    append(f, "scale-hot", 0, 12_000, 1).await?;
    append(f, "scale-cold", 0, 3_000, 100).await?;
    install_explain(f).await?;
    explain(f, "12,000 hot / 101 active").await?;
    for limit in [32usize, 1] {
        if limit == 1 {
            sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending' WHERE message_id LIKE 'scale-hot-%' OR message_id LIKE 'scale-cold-%'").execute(&f.owner).await?;
        }
        drain(f, limit, 15_000).await?;
    }
    append(f, "scale-wide", 0, 1_000, 1_000).await?;
    append(f, "scale-null", 0, 1_000, 0).await?;
    explain(f, "1,000 active / 1,000 unpartitioned").await?;
    drain(f, 32, 2_000).await?;
    Ok(())
}

pub(super) async fn profile_populations(f: &Fixture) -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("sqlx::postgres::notice=info")
        .with_ansi(false)
        .try_init();
    append(f, "profile-history", 0, 512, 512).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='published' WHERE message_id LIKE 'profile-history-%'").execute(&f.owner).await?;
    let mut baseline = std::collections::HashMap::new();
    for (start, count) in [(0, 1000), (1000, 9000)] {
        append(f, "scale-wide", start, count, start + count).await?;
        append(f, "scale-null", start, count, 0).await?;
        println!("claim-profile population={}", 2 * (start + count));
        profile_limits(f, "wide", &mut baseline).await?;
        seed_profile_leases(f).await?;
        profile_limits(f, "leases-dr", &mut baseline).await?;
        sqlx::query("DELETE FROM rss_transactional_messaging.dr_members WHERE operation_id='00000000-0000-0000-0000-000000003281'").execute(&f.owner).await?;
        sqlx::query("DELETE FROM rss_transactional_messaging.dr_plans WHERE operation_id='00000000-0000-0000-0000-000000003281'").execute(&f.owner).await?;
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',lease_token=NULL,lease_until=NULL,claim_epoch=1,retry_after=clock_timestamp() WHERE message_id LIKE 'scale-null-%' AND status='publishing'").execute(&f.owner).await?;
    }
    Ok(())
}

async fn profile_limits(
    f: &Fixture,
    scenario: &'static str,
    baseline: &mut std::collections::HashMap<(&'static str, i32, i32), u64>,
) -> anyhow::Result<()> {
    for scan in [64_i32, 128] {
        for limit in [1, 32] {
            measure_claim(f, scenario, scan, limit).await?;
            let blocks = explain_claim(f, scenario, scan, limit).await?;
            if let Some(small) = baseline.insert((scenario, scan, limit), blocks) {
                assert!(
                    blocks <= small * 3 + 128,
                    "claim shared blocks grew with due heads: {scenario} scan={scan} limit={limit} {small} -> {blocks}"
                );
            }
        }
    }
    Ok(())
}

/// One due head among future retries. Top-level function buffers include the SQL
/// executed inside the SECURITY DEFINER functions, including both wakeup probes.
pub(super) async fn sparse_due(f: &Fixture) -> anyhow::Result<()> {
    let small = sparse_population(f, 0, 100).await?;
    let large = sparse_population(f, 100, 10_000).await?;
    for ((name, before), after) in ["claim", "wakeup"].into_iter().zip(small).zip(large) {
        assert!(
            after <= before * 8 + 128,
            "{name} work grew with future heads: {before} -> {after}"
        );
    }
    original_scope_work(f).await
}

const SPARSE_CLAIM: &str =
    "SELECT message_id FROM rss_transactional_messaging.claim_outbox($1::uuid,'orders',1,64,60000)";
const SPARSE_WAKEUP: &str =
    "SELECT due_now,next_us FROM rss_transactional_messaging.next_outbox_wakeup($1::uuid,'orders')";

async fn original_scope_work(f: &Fixture) -> anyhow::Result<()> {
    // Make the full prior population due before promotion. The current epoch has a single head.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=statement_timestamp() WHERE message_id LIKE 'sparse-%'")
        .execute(&f.owner).await?;
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid",
    )
    .bind(tenant().to_string())
    .execute(&f.owner)
    .await?;
    append_at_epoch(f, "original-due", 0, 1, 0, 2).await?;
    sqlx::query("ANALYZE rss_transactional_messaging.outbox")
        .execute(&f.owner)
        .await?;
    let mut tx = f.raw_worker.begin().await?;
    scope_original(&mut tx, 2).await?;
    let wakeup: (bool, Option<i64>) = sqlx::query_as(SPARSE_WAKEUP)
        .bind(tenant().to_string())
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(wakeup, (true, None));
    let claimed: Vec<String> = sqlx::query_scalar(SPARSE_CLAIM)
        .bind(tenant().to_string())
        .fetch_all(&mut *tx)
        .await?;
    assert_eq!(claimed, ["original-due-0"]);
    tx.rollback().await?;
    for (name, sql) in [
        ("original-claim", SPARSE_CLAIM),
        ("original-wakeup", SPARSE_WAKEUP),
    ] {
        let blocks = sparse_work(f, name, sql, 10_000, Some(2)).await?;
        assert!(
            blocks < 512,
            "{name} inspected retired sources: {blocks} blocks"
        );
    }
    Ok(())
}

async fn scope_original(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    epoch: i64,
) -> anyhow::Result<()> {
    sqlx::query("SELECT set_config('rss.execution_epoch',$1,true),set_config('rss.outbox_source_scope','original',true)")
        .bind(epoch.to_string()).execute(&mut **tx).await?;
    Ok(())
}

async fn sparse_population(
    f: &Fixture,
    start: usize,
    population: usize,
) -> anyhow::Result<[u64; 2]> {
    append(f, "sparse", start, population - start, population).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=statement_timestamp()+interval '1 day' WHERE message_id<>'sparse-0' AND retry_after<=statement_timestamp()")
        .execute(&f.owner).await?;
    sqlx::query("ANALYZE rss_transactional_messaging.outbox")
        .execute(&f.owner)
        .await?;

    let mut tx = f.raw_worker.begin().await?;
    let (due, next): (bool, Option<i64>) = sqlx::query_as(SPARSE_WAKEUP)
        .bind(tenant().to_string())
        .fetch_one(&mut *tx)
        .await?;
    assert!(due && next.is_some_and(|us| us > 0));
    let claimed: Vec<String> = sqlx::query_scalar(SPARSE_CLAIM)
        .bind(tenant().to_string())
        .fetch_all(&mut *tx)
        .await?;
    assert_eq!(claimed, ["sparse-0"]);
    tx.rollback().await?;

    Ok([
        sparse_work(f, "claim", SPARSE_CLAIM, population, None).await?,
        sparse_work(f, "wakeup", SPARSE_WAKEUP, population, None).await?,
    ])
}

async fn sparse_work(
    f: &Fixture,
    name: &str,
    sql: &'static str,
    population: usize,
    original_epoch: Option<i64>,
) -> anyhow::Result<u64> {
    let mut blocks = Vec::new();
    for attempt in 0..4 {
        let mut tx = f.raw_worker.begin().await?;
        if let Some(epoch) = original_epoch {
            scope_original(&mut tx, epoch).await?;
        }
        let plan: serde_json::Value = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}"
        )))
        .bind(tenant().to_string())
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        let root = &plan[0]["Plan"];
        let visited = shared_blocks(root)?;
        assert_eq!(root["Actual Rows"].as_u64(), Some(1));
        if attempt > 0 {
            println!(
                "sparse-due operation={name} population={population} shared_blocks={visited} elapsed_ms={}",
                plan[0]["Execution Time"]
            );
            blocks.push(visited);
        }
    }
    blocks.sort_unstable();
    Ok(blocks[1])
}

fn shared_blocks(root: &serde_json::Value) -> anyhow::Result<u64> {
    let blocks = |field: &str| {
        root[field]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("missing {field} in {root}"))
    };
    let visited = blocks("Shared Hit Blocks")? + blocks("Shared Read Blocks")?;
    anyhow::ensure!(visited > 0, "missing buffer accesses in {root}");
    Ok(visited)
}

// A fixed read-only query runs with the same service login and effective relay role as claim.
// No generic SQL execution or broader table grants are exposed to the consumer fixture.
pub(super) async fn install_explain(f: &Fixture) -> anyhow::Result<()> {
    let body: String = sqlx::query_scalar("SELECT prosrc FROM pg_proc WHERE oid='rss_transactional_messaging.outbox_claim_window(uuid,text,timestamptz,bigint,integer,timestamptz,integer,boolean)'::regprocedure").fetch_one(&f.owner).await?;
    let query = format!(
        "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) {}",
        body.replace("p_tenant", "$1::uuid")
            .replace("p_domain", "$2")
            .replace("p_at", "'-infinity'::timestamptz")
            .replace("p_seq", "0::bigint")
            .replace("p_lane", "0::integer")
            .replace("p_through", "statement_timestamp()")
            .replace("p_original", "false")
            .replace("p_take", "$3::integer")
    );
    let ddl = format!(
        "GRANT CREATE ON SCHEMA public TO rss_tmsg_relay; CREATE FUNCTION public.explain_heads(p_tenant uuid,p_domain text,p_budget integer) RETURNS json LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,rss_transactional_messaging,pg_temp AS $explain$ DECLARE plan json; BEGIN EXECUTE '{}' INTO plan USING p_tenant,p_domain,p_budget; RETURN plan; END $explain$; ALTER FUNCTION public.explain_heads(uuid,text,integer) OWNER TO rss_tmsg_relay; REVOKE ALL ON FUNCTION public.explain_heads(uuid,text,integer) FROM PUBLIC; GRANT EXECUTE ON FUNCTION public.explain_heads(uuid,text,integer) TO projection_worker; REVOKE CREATE ON SCHEMA public FROM rss_tmsg_relay;",
        query.replace('\'', "''")
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(ddl))
        .execute(&f.owner)
        .await?;
    Ok(())
}
pub(super) fn examined(plan: &serde_json::Value) -> f64 {
    let own = if matches!(
        plan["Relation Name"].as_str(),
        Some("outbox" | "outbox_partitions")
    ) {
        (plan["Actual Rows"].as_f64().unwrap_or(0.0)
            + plan["Rows Removed by Filter"].as_f64().unwrap_or(0.0)
            + plan["Rows Removed by Index Recheck"]
                .as_f64()
                .unwrap_or(0.0))
            * plan["Actual Loops"].as_f64().unwrap_or(1.0)
    } else {
        0.0
    };
    own + plan["Plans"]
        .as_array()
        .map_or(0.0, |children| children.iter().map(examined).sum::<f64>())
}
pub(super) async fn explain(f: &Fixture, label: &str) -> anyhow::Result<serde_json::Value> {
    sqlx::query("ANALYZE rss_transactional_messaging.outbox")
        .execute(&f.owner)
        .await?;
    let mut tx = f.raw_worker.begin().await?;
    let plan: serde_json::Value =
        sqlx::query_scalar("SELECT public.explain_heads($1::uuid,'orders',64)")
            .bind(tenant().to_string())
            .fetch_one(&mut *tx)
            .await?;
    tx.rollback().await?;
    let rows = examined(&plan[0]["Plan"]);
    println!("head-plan {label}: examined={rows} {plan}");
    assert!(rows < 1024.0, "heads must not inspect every hot successor");
    Ok(plan[0]["Plan"].clone())
}

async fn drain(f: &Fixture, limit: usize, expected: usize) -> anyhow::Result<()> {
    let store = PgOutboxStore::<()>::new(
        f.worker.clone(),
        domain()?,
        DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )?,
    )?;
    let mut progress = Progress::default();
    let timer = Timer::new();
    let mut claims = Vec::new();
    let mut wakeups = Vec::new();
    let mut empty_pages = 0usize;
    let started = timer.now();
    loop {
        let at = timer.now();
        let wake = store
            .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
            .await?;
        wakeups.push((timer.now() - at).as_micros());
        let at = timer.now();
        let batch = store
            .claim_partition_heads(
                crate::execution(crate::fixture_tenant(), 1),
                NonZeroUsize::try_from(limit)?,
                deadline(),
            )
            .await
            .into_result()?;
        claims.push((timer.now() - at).as_micros());
        if batch.is_empty() {
            if wake.due_now() {
                empty_pages += 1;
                anyhow::ensure!(
                    empty_pages <= expected.div_ceil(64) + 2,
                    "drain stalled: claimed={}, empty_pages={empty_pages}, due_now={}",
                    progress.seen.len(),
                    wake.due_now()
                );
                continue;
            }
            break;
        }
        empty_pages = 0;
        assert!(wake.due_now());
        for claim in batch {
            let message = PgOutboxStore::<()>::message(&claim);
            progress.observe(
                message.message_id().as_str(),
                message.partition().map(|p| p.key().as_str()),
                limit,
            )?;
            store
                .settle(claim, OutboxSettlement::Published(()), deadline())
                .await
                .into_result()?;
        }
    }
    assert_eq!(progress.seen.len(), expected);
    println!(
        "drain limit={limit} count={} elapsed_ms={}",
        progress.seen.len(),
        (timer.now() - started).as_millis()
    );
    distribution("claim", limit, &mut claims);
    distribution("wakeup", limit, &mut wakeups);
    idle_latency(&store, limit).await
}
async fn idle_latency(store: &PgOutboxStore<()>, limit: usize) -> anyhow::Result<()> {
    let timer = Timer::new();
    let mut idle = Vec::new();
    for _ in 0..20 {
        let at = timer.now();
        assert!(
            !store
                .next_wakeup(crate::execution(crate::fixture_tenant(), 1), deadline())
                .await?
                .due_now()
        );
        idle.push((timer.now() - at).as_micros());
    }
    distribution("idle-wakeup", limit, &mut idle);
    Ok(())
}
fn distribution(operation: &str, limit: usize, samples: &mut [u128]) {
    samples.sort_unstable();
    let n = samples.len();
    println!(
        "latency_us operation={operation} limit={limit} n={n} min={} p50={} p95={} p99={} max={}",
        samples[0],
        samples[(n - 1) * 50 / 100],
        samples[(n - 1) * 95 / 100],
        samples[(n - 1) * 99 / 100],
        samples[n - 1]
    );
}

#[derive(Default)]
struct Progress {
    seen: std::collections::HashSet<String>,
    last: std::collections::HashMap<String, usize>,
    cold: usize,
}
impl Progress {
    fn observe(&mut self, id: &str, partition: Option<&str>, limit: usize) -> anyhow::Result<()> {
        if let Some(partition) = partition {
            let ordinal: usize = id
                .rsplit('-')
                .next()
                .ok_or_else(|| anyhow::anyhow!("fixture ordinal"))?
                .parse()?;
            if let Some(previous) = self.last.insert(partition.to_owned(), ordinal) {
                assert!(ordinal > previous, "partition order");
            }
        }
        if id.starts_with("scale-cold-") {
            self.cold += 1;
            if self.cold == 3_000 && limit == 32 {
                assert!(
                    self.seen.len() < 15_000 - 1,
                    "cold partitions drain while the hot partition still has backlog"
                );
            }
        }
        assert!(self.seen.insert(id.to_owned()), "no duplicate settlement");
        Ok(())
    }
}

pub(super) struct Published(pub(super) tokio::sync::mpsc::UnboundedSender<String>);
impl rss_transactional_messaging::transport::Publisher<Vec<u8>> for Published {
    type Receipt = ();
    async fn publish(
        &self,
        message: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> rss_transactional_messaging::transport::PublishOutcome<()> {
        let _ = self.0.send(message.id().as_str().to_owned());
        rss_transactional_messaging::transport::PublishOutcome::Confirmed(())
    }
}
async fn measure_claim(f: &Fixture, scenario: &str, scan: i32, limit: i32) -> anyhow::Result<()> {
    use sqlx::Connection as _;
    let mut plain = sqlx::PgConnection::connect_with(f.owner.connect_options().as_ref()).await?;
    sqlx::query("SET SESSION AUTHORIZATION projection_worker")
        .execute(&mut plain)
        .await?;
    let timer = Timer::new();
    let mut latency = Vec::new();
    for attempt in 0..11 {
        let at = timer.now();
        let mut tx = plain.begin().await?;
        let rows:Vec<i64>=sqlx::query_scalar("SELECT seq FROM rss_transactional_messaging.claim_outbox($1::uuid,'orders',$2,$3,60000)").bind(tenant().to_string()).bind(limit).bind(scan).fetch_all(&mut *tx).await?;
        assert!(rows.len() <= limit.min(scan) as usize);
        if scenario == "wide" {
            assert_eq!(rows.len(), limit as usize);
        }
        tx.rollback().await?;
        if attempt == 0 {
            println!(
                "first claim scenario={scenario} scan={scan} limit={limit} claimed={} elapsed_us={}",
                rows.len(),
                (timer.now() - at).as_micros()
            );
        } else {
            latency.push((timer.now() - at).as_micros());
        }
    }
    distribution(
        &format!("claim-transaction-{scan}-{scenario}"),
        limit as usize,
        &mut latency,
    );
    plain.close().await?;
    Ok(())
}
async fn explain_claim(f: &Fixture, scenario: &str, scan: i32, limit: i32) -> anyhow::Result<u64> {
    use sqlx::Connection as _;
    let mut c = sqlx::PgConnection::connect_with(f.owner.connect_options().as_ref()).await?;
    sqlx::raw_sql("LOAD 'auto_explain'; SET auto_explain.log_min_duration=0; SET auto_explain.log_nested_statements=on; SET auto_explain.log_analyze=on; SET auto_explain.log_buffers=on; SET auto_explain.log_timing=off; SET auto_explain.log_format=json; SET auto_explain.log_level=notice; SET SESSION AUTHORIZATION projection_worker;").execute(&mut c).await?;
    println!("claim-profile scan_budget={scan} scenario={scenario} limit={limit}");
    let mut tx = c.begin().await?;
    let plan: serde_json::Value = sqlx::query_scalar(
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT seq FROM rss_transactional_messaging.claim_outbox($1::uuid,'orders',$2,$3,60000)",
    )
    .bind(tenant().to_string())
    .bind(limit)
    .bind(scan)
    .fetch_one(&mut *tx)
    .await?;

    tx.rollback().await?;
    c.close().await?;
    shared_blocks(&plan[0]["Plan"])
}

async fn seed_profile_leases(f: &Fixture) -> anyhow::Result<()> {
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='publishing',lease_token=gen_random_uuid(),lease_until=clock_timestamp()+interval '1 minute',automatic_retry_deadline=clock_timestamp()+interval '1 day',retry_after=clock_timestamp()-interval '1 hour' WHERE seq IN (SELECT seq FROM rss_transactional_messaging.outbox WHERE message_id LIKE 'scale-null-%' ORDER BY seq LIMIT 192)").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE seq IN (SELECT seq FROM rss_transactional_messaging.outbox WHERE status='publishing' ORDER BY seq LIMIT 64)").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET claim_epoch=0 WHERE seq IN (SELECT seq FROM rss_transactional_messaging.outbox WHERE status='publishing' ORDER BY seq OFFSET 128 LIMIT 64)").execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()+interval '1 day' WHERE status='published'").execute(&f.owner).await?;
    sqlx::query("INSERT INTO rss_transactional_messaging.dr_plans(tenant_id,operation_id,request_digest,lineage,epoch,kind,evidence) VALUES($1::uuid,'00000000-0000-0000-0000-000000003281',sha256('profile'::bytea),decode(repeat('02',16),'hex'),1,'database','{}')").bind(tenant().to_string()).execute(&f.owner).await?;
    sqlx::query("INSERT INTO rss_transactional_messaging.dr_members(tenant_id,operation_id,ordinal,message_id,consumer_group,fingerprint,outbox_seq,status) SELECT tenant_id,'00000000-0000-0000-0000-000000003281',(row_number() OVER(ORDER BY seq)-1)::integer,message_id,'',fingerprint,seq,'pending' FROM rss_transactional_messaging.outbox WHERE status='published' AND payload IS NOT NULL ORDER BY seq LIMIT 512").execute(&f.owner).await?;
    sqlx::query("ANALYZE rss_transactional_messaging.outbox")
        .execute(&f.owner)
        .await?;
    Ok(())
}
