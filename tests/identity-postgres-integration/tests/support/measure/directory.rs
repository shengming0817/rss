//! Opt-in paired public list_accounts workload. Use the same driver on both revisions.
use super::*;
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rss_identity_core::directory::AccountQuery;
use serde_json::Value;

async fn page(
    f: &Fixture,
    store: &Authority,
    q: &AccountQuery,
    cursor: Option<String>,
) -> anyhow::Result<AccountPage> {
    Ok(store
        .list_accounts(f.actor().await?, q.clone(), cursor, deadline())
        .await?)
}

// Bootstrap the middle of the UUID space with the fresh fixture's signing key.
// The measured deep page receives the unmodified continuation of this public call.
async fn deep(f: &Fixture, store: &Authority, q: &AccountQuery) -> anyhow::Result<String> {
    let first = page(f, store, q, None)
        .await?
        .next_cursor
        .context("first cursor")?;
    let mut body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(first)?[32..])?;
    body["position"] = json!(["8899aabb-ccdd-4eef-aabb-8899aabbccdd"]);
    let bytes = serde_json::to_vec(&body)?;
    let mut input = b"identity.accounts.cursor.v1\0".to_vec();
    input.extend(&bytes);
    let mut signed: Vec<u8> = sqlx::query_scalar(
        "SELECT public.hmac($1,account_cursor_key,'sha256') FROM identity_authority.deployment",
    )
    .bind(input)
    .fetch_one(&f.owner)
    .await?;
    signed.extend(bytes);
    page(f, store, q, Some(URL_SAFE_NO_PAD.encode(signed)))
        .await?
        .next_cursor
        .context("deep continuation")
}

async fn sample(
    f: &Fixture,
    store: &Authority,
    q: &AccountQuery,
    cursor: Option<String>,
    label: &str,
    trace: bool,
) -> anyhow::Result<()> {
    let actor = f.actor().await?;
    let start = Instant::now();
    let call = store.list_accounts(actor, q.clone(), cursor, deadline());
    let (page, cost) = if trace {
        mixed_plan::directory(call).await
    } else {
        (call.await, Value::Null)
    };
    let us = start.elapsed().as_micros();
    let page = page?;
    ensure!(page.accounts.len() == 1 && page.next_cursor.is_some());
    if trace {
        ensure!(
            cost["directory_plans"]
                .as_array()
                .is_some_and(|p| !p.is_empty()),
            "missing directory plan"
        );
    }
    println!(
        "DIRECTORY_SAMPLE {}",
        json!({"case":label,"us":us,"cost":cost})
    );
    Ok(())
}

async fn ordinary(f: &Fixture, store: &Authority, source: &str, trace: bool) -> anyhow::Result<()> {
    for (shape, filter) in [
        ("display", None),
        ("available", Some("departmentStatus==available")),
    ] {
        for order in ["principalId", "-principalId"] {
            let q = AccountQuery::parse(
                filter,
                Some(order),
                Some("departmentStatus"),
                Some(source),
                1,
            )?;
            let cursor = deep(f, store, &q).await?;
            for (where_, seek) in [("first", None), ("deep", Some(cursor))] {
                for _ in 0..if trace { 1 } else { 7 } {
                    sample(
                        f,
                        store,
                        &q,
                        seek.clone(),
                        &format!("{shape}/{order}/{where_}"),
                        trace,
                    )
                    .await?;
                }
            }
        }
    }
    Ok(())
}

async fn sparse(f: &Fixture, store: &Authority, source: &str, trace: bool) -> anyhow::Result<()> {
    sqlx::query("UPDATE identity_authority.memberships m SET active=false FROM identity_authority.external_identities e WHERE m.tenant_id=$1::uuid AND m.tenant_id=e.tenant_id AND m.principal_id=e.principal_id AND get_byte(uuid_send(m.principal_id),15)%32<>0").bind(A).execute(&f.owner).await?;
    for sort in ["principalId", "-principalId"] {
        let q = AccountQuery::parse(
            Some("departmentStatus==available"),
            Some(sort),
            Some("departmentStatus"),
            Some(source),
            1,
        )?;
        let cursor = deep(f, store, &q).await?;
        for pos in [None, Some(cursor)] {
            let label = format!(
                "sparse/{sort}/{}",
                if pos.is_some() { "deep" } else { "first" }
            );
            for _ in 0..if trace { 1 } else { 7 } {
                sample(f, store, &q, pos.clone(), &label, trace).await?;
            }
        }
    }
    sqlx::query("UPDATE identity_authority.memberships SET active=true WHERE tenant_id=$1::uuid AND NOT active").bind(A).execute(&f.owner).await?;
    Ok(())
}

async fn isolation(f: &Fixture, store: &Authority, source: &str) -> anyhow::Result<()> {
    let now = clock_us(f).await? / 1_000_000;
    let end = now + 35;
    sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb(CASE WHEN tenant_id=$1::uuid THEN $2::bigint ELSE $3::bigint END)) WHERE principal_id=md5('account8')::uuid")
        .bind(A).bind(end).bind(now+8).execute(&f.owner).await?;
    sqlx::raw_sql("SET search_path=identity_authority,public;
        INSERT INTO providers SELECT tenant_id,md5('provider2')::uuid,config_version,revocation_epoch,enabled,settings,assurance_profile,credential_version FROM providers WHERE provider_id=md5('provider1')::uuid;
        INSERT INTO external_identities SELECT tenant_id,md5(identity_id::text)::uuid,principal_id,md5('provider2')::uuid,issuer,subject FROM external_identities WHERE principal_id=md5('account8')::uuid;
        INSERT INTO sessions(tenant_id,principal_id,session_id,authentication_source,credential_kind,token_hash,auth_epoch,membership_epoch,
          issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,auth_facts)
          SELECT tenant_id,principal_id,gen_random_uuid(),authentication_source,credential_kind,sha256(token_hash),auth_epoch,membership_epoch,
          issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,md5(external_identity_id::text)::uuid,md5('provider2')::uuid,provider_epoch,1,
          jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb(floor(extract(epoch FROM clock_timestamp()))::bigint+11))
          FROM sessions WHERE principal_id=md5('account8')::uuid; RESET search_path").execute(&f.owner).await?;
    for filter in [None, Some("departmentStatus==available")] {
        let q = AccountQuery::parse(filter, None, Some("departmentStatus"), Some(source), 1)?;
        let token = page(f, store, &q, None)
            .await?
            .next_cursor
            .context("scope cursor")?;
        let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token)?[32..])?;
        ensure!(
            body["expires"] == end,
            "foreign transition narrowed the local window"
        );
    }
    sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb(4102444800::bigint)) WHERE principal_id=md5('account8')::uuid").execute(&f.owner).await?;
    Ok(())
}

async fn history(f: &Fixture, store: &Authority, source: &str, trace: bool) -> anyhow::Result<()> {
    // Every owner has a superseded observation. Move one old boundary into the
    // window on three requests out of four; include the entire request in cost.
    sqlx::raw_sql("INSERT INTO identity_authority.sessions
      (tenant_id,principal_id,session_id,authentication_source,credential_kind,token_hash,auth_epoch,membership_epoch,
       issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,auth_facts)
      SELECT tenant_id,principal_id,md5(session_id::text)::uuid,authentication_source,credential_kind,sha256(token_hash||'history'::bytea),auth_epoch,membership_epoch,
       issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,2,auth_facts
       FROM identity_authority.sessions WHERE source_provider_id IS NOT NULL; ANALYZE identity_authority.sessions").execute(&f.owner).await?;
    let q = AccountQuery::parse(
        Some("departmentStatus==available"),
        None,
        Some("departmentStatus"),
        Some(source),
        1,
    )?;
    for i in 0..12 {
        let row=sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',
           to_jsonb(CASE WHEN $2 THEN floor(extract(epoch FROM clock_timestamp()))::bigint+20 ELSE 4102444800 END))
           WHERE tenant_id=$1::uuid AND principal_id=md5('account4')::uuid AND facts_sequence=1")
            .bind(A).bind(i%4!=0).execute(&f.owner).await?;
        ensure!(row.rows_affected() == 1);
        sample(
            f,
            store,
            &q,
            None,
            if i % 4 == 0 {
                "history/clear"
            } else {
                "history/stale"
            },
            trace,
        )
        .await?;
    }
    Ok(())
}

async fn contention(f: &Fixture, store: &Authority, source: &str) -> anyhow::Result<(i64, i64)> {
    let s = f.login().await?;
    // Inspect and activity share lock_session SQL. Prepare all listing proofs outside
    // the observation window so only actual activity requests enter the wait distribution.
    let mut actors = Vec::with_capacity(48);
    for _ in 0..48 {
        actors.push(f.actor().await?);
    }
    let directory = async {
        for (i, actor) in actors.into_iter().enumerate() {
            let filter = (i % 2 == 0).then_some("departmentStatus==available");
            let q = AccountQuery::parse(filter, None, Some("departmentStatus"), Some(source), 1)?;
            let page = store.list_accounts(actor, q, None, deadline()).await?;
            ensure!(page.accounts.len() == 1);
        }
        anyhow::Ok(())
    };
    let auth = async {
        for _ in 0..160 {
            store
                .authenticate_session(binding(f.key.tenant), oidc::secret(&s), deadline())
                .await?;
        }
        anyhow::Ok(())
    };
    // PG log timestamps have millisecond resolution; separate setup from the measured transactions.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let start = clock_us(f).await?;
    tokio::try_join!(directory, auth)?;
    let end = clock_us(f).await?;
    println!(
        "DIRECTORY_MIX {}",
        json!({"db":f.database,"start":start,"end":end,"lists":48,"auth":160})
    );
    Ok((start, end))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "paired public department directory workload on PG 17.6"]
async fn department_pages() -> anyhow::Result<()> {
    let lane = std::env::var("RSS_DIRECTORY_LANE").unwrap_or_else(|_| "time".into());
    ensure!(["time", "plans", "generic", "locks"].contains(&lane.as_str()));
    let trace = matches!(lane.as_str(), "plans" | "generic");
    let network = testkit::bridge_network("department-pages").await?;
    let pg = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "identity-pg",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let f = Fixture::new(&pg, rss_audit_postgres::Integrity::Plain).await?;
    f.bootstrap().await?;
    sqlx::raw_sql("CREATE EXTENSION pgcrypto")
        .execute(&f.owner)
        .await?;
    sqlx::raw_sql(include_str!("directory-seed.sql"))
        .execute(&f.owner)
        .await?;
    let counts: (i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE tenant_id=$1::uuid),count(*) FILTER(WHERE tenant_id=$2::uuid) FROM identity_authority.accounts")
        .bind(A).bind(B).fetch_one(&f.owner).await?;
    ensure!(counts == (10_000, 100));
    let source: String = sqlx::query_scalar("SELECT md5('provider1')::uuid::text")
        .fetch_one(&f.owner)
        .await?;
    if trace {
        mixed::configure_trace(&f).await?;
    }
    if lane == "generic" {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE identity_runtime IN DATABASE {} SET plan_cache_mode=force_generic_plan",
            f.database
        )))
        .execute(&f.owner)
        .await?;
    }
    if lane == "locks" {
        sqlx::raw_sql("ALTER SYSTEM SET log_line_prefix='%n|%p|%d| '")
            .execute(&f.owner)
            .await?;
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&f.owner)
            .await?;
        for setting in [
            "log_min_duration_statement=0",
            "log_parameter_max_length=0",
            "log_lock_waits=on",
            "deadlock_timeout='1ms'",
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE identity_runtime IN DATABASE {} SET {setting}",
                f.database
            )))
            .execute(&f.owner)
            .await?;
        }
    }
    let runtime = f.runtime_as("identity_runtime").await?;
    let store = Authority::connect_runtime(
        runtime.clone(),
        Arc::new(PasswordKdf::new(
            NonZeroUsize::MIN,
            NonZeroU64::new(128 * 1024 * 1024).context("KDF memory")?,
        )?),
        f.config(),
        binding(f.key.tenant),
        f.policy.clone(),
        deadline(),
    )
    .await?;
    if lane == "locks" {
        let (start, end) = contention(&f, &store, &source).await?;
        let output = std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/support/measure/directory_locks.py"
            ))
            .arg(network.name())
            .arg(&f.database)
            .arg(start.to_string())
            .arg(end.to_string())
            .output()?;
        ensure!(
            output.status.success(),
            "lock extraction: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        print!("{}", String::from_utf8(output.stdout)?);
    } else {
        ordinary(&f, &store, &source, trace).await?;
        sparse(&f, &store, &source, trace).await?;
        isolation(&f, &store, &source).await?;
        history(&f, &store, &source, trace).await?;
    }
    drop(store);
    runtime.close().await;
    f.close().await;
    Ok(())
}
