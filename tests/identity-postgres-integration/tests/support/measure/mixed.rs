//! Fixed operation schedule on the public Authority paths; DB setup is outside each sample.
//! Run paired.py with immutable driver and runtime revisions for timing, allocations and diagnostics.
use super::*;
use futures::{StreamExt, TryStreamExt, stream};
use rss_identity_core::directory::AccountQuery;

#[derive(Clone, Copy, Debug)]
pub(super) enum Distribution {
    Single,
    SameTenant,
    MultiTenant,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Work {
    Directory,
    Password,
    Active,
    Trust,
}

struct Inputs<'a> {
    store: &'a Authority,
    trusted: &'a Federation,
    withdrawn: Federation,
    subjects: &'a [Subject],
    credentials: Vec<SessionSecret>,
    trust: std::collections::HashMap<TenantId, tokio::sync::Mutex<bool>>,
}

pub(super) async fn configure_trace(f: &Fixture) -> anyhow::Result<()> {
    for setting in [
        "session_preload_libraries='auto_explain'",
        "auto_explain.log_min_duration=0",
        "auto_explain.log_level=notice",
        "client_min_messages=notice",
        "auto_explain.log_analyze=on",
        "auto_explain.log_nested_statements=on",
        "auto_explain.log_buffers=on",
        "auto_explain.log_wal=on",
        "auto_explain.log_timing=off",
        "auto_explain.log_format=json",
        "auto_explain.log_parameter_max_length=0",
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE identity_runtime IN DATABASE {} SET {setting}",
            f.database
        )))
        .execute(&f.owner)
        .await?;
    }
    Ok(())
}

// Each group of four requests shares a distinct fresh valid local credential. Half can
// already reach absolute expiry without writing, half must extend a shorter idle deadline.
async fn sessions(
    f: &Fixture,
    input: &Inputs<'_>,
    work: Work,
    count: usize,
) -> anyhow::Result<Vec<SessionSecret>> {
    let groups = match work {
        Work::Active => count.div_ceil(4),
        Work::Trust => count / 2,
        _ => return Ok(vec![]),
    };
    let mut secrets = Vec::with_capacity(groups);
    let mut hashes = Vec::with_capacity(groups);
    let mut templates = Vec::with_capacity(groups);
    let mut ids = Vec::with_capacity(groups);
    for group in 0..groups {
        let subject = if work == Work::Trust {
            let n = 2 * group + 1;
            n / 4 + n % 4
        } else {
            group
        };
        let secret = SessionSecret::generate()?;
        hashes.push(secret.digest().to_vec());
        secrets.push(secret);
        ids.push(uuid::Uuid::new_v4());
        templates.push(
            input.credentials[subject % input.subjects.len()]
                .digest()
                .to_vec(),
        );
    }
    let inserted = sqlx::query("INSERT INTO identity_authority.sessions
          (tenant_id,principal_id,session_id,authentication_source,local_authenticated_at,credential_kind,
           token_hash,auth_epoch,membership_epoch,issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at)
          SELECT tenant_id,principal_id,k.id,'local_password',t-60,'cookie',k.digest,auth_epoch,membership_epoch,
            t-60,900,960,CASE WHEN k.n%2=1 THEN t+900 ELSE t+60 END,t+900
          FROM unnest($1::uuid[],$2::bytea[],$3::bytea[]) WITH ORDINALITY k(id,digest,template,n)
          JOIN identity_authority.sessions s ON s.token_hash=k.template
          CROSS JOIN (SELECT floor(extract(epoch FROM statement_timestamp()))::bigint t) clock")
          .bind(ids).bind(hashes).bind(templates).execute(&f.owner).await?;
    anyhow::ensure!(inserted.rows_affected() == groups as u64);
    Ok(secrets)
}

#[allow(
    clippy::cognitive_complexity,
    reason = "fixed four-way workload schedule for reproducible paired runs"
)]
async fn request(
    input: &Inputs<'_>,
    work: Work,
    n: usize,
    fresh: &[SessionSecret],
    fingerprint: Option<&mut bool>,
) -> anyhow::Result<(&'static str, &'static str)> {
    let i = (n / 4 + if work == Work::Active { 0 } else { n % 4 }) % input.subjects.len();
    let s = &input.subjects[i];
    let binding = binding(s.key.tenant);
    let cookie = || SessionSecret::parse(input.credentials[i].expose().into());
    let proof = || async {
        anyhow::Ok(
            input
                .store
                .inspect_session(binding, cookie()?, deadline())
                .await?,
        )
    };
    let (operation, result) = match (work, n % 4) {
        (Work::Directory, 0) => {
            let q = AccountQuery::parse(None, Some("login"), Some("principalId,login"), None, 16)?;
            let page = input
                .store
                .list_accounts(proof().await?, q, None, deadline())
                .await?;
            anyhow::ensure!(!page.accounts.is_empty());
            ("directory", Ok(()))
        }
        (Work::Directory, 1) => (
            "account",
            input
                .store
                .read_account(proof().await?, s.key, deadline())
                .await
                .map(drop),
        ),
        (Work::Directory, 2) => (
            "personal_page",
            input
                .store
                .list_sessions(proof().await?, None, 16, deadline())
                .await
                .map(drop),
        ),
        (Work::Directory, 3) if n % 8 == 7 => (
            "healthy_login",
            input
                .store
                .login_local(
                    binding,
                    login(&s.name),
                    password(),
                    source(),
                    None,
                    deadline(),
                )
                .await
                .map(drop),
        ),
        (Work::Directory, _) => (
            "authenticate",
            input
                .store
                .authenticate_session(binding, cookie()?, deadline())
                .await
                .map(drop),
        ),
        (Work::Password, 0 | 2) => (
            "failed_password",
            input
                .store
                .login_local(
                    binding,
                    login(&s.name),
                    Password::new("wrong-fixture-password".into())?,
                    source(),
                    None,
                    deadline(),
                )
                .await
                .map(drop),
        ),
        (Work::Password, _) => (
            "login",
            input
                .store
                .login_local(
                    binding,
                    login(&s.name),
                    password(),
                    source(),
                    None,
                    deadline(),
                )
                .await
                .map(drop),
        ),
        (Work::Active, 3) if n / 4 % 2 == 1 => {
            let key = SessionSecret::parse(fresh[n / 4].expose().into())?;
            let actor = input
                .store
                .inspect_session(binding, key, deadline())
                .await?;
            (
                "revoke",
                input.store.revoke_current_session(actor, deadline()).await,
            )
        }
        (Work::Active, 3) => (
            "rotate",
            input
                .store
                .refresh_session(
                    binding,
                    SessionSecret::parse(fresh[n / 4].expose().into())?,
                    deadline(),
                )
                .await
                .map(drop),
        ),
        (Work::Active, _) => (
            if (n / 4).is_multiple_of(2) {
                "active_at_absolute"
            } else {
                "active_renewable"
            },
            input
                .store
                .authenticate_session(
                    binding,
                    SessionSecret::parse(fresh[n / 4].expose().into())?,
                    deadline(),
                )
                .await
                .map(drop),
        ),
        (Work::Trust, 0 | 2) => {
            let current = fingerprint.ok_or_else(|| anyhow::anyhow!("trust controller absent"))?;
            let fed = if *current {
                &input.withdrawn
            } else {
                input.trusted
            };
            let result = fed.reconcile_assurance_profiles(binding, deadline()).await;
            if result.is_ok() {
                *current = !*current;
            }
            ("reconcile", result)
        }
        (Work::Trust, _) => (
            "audit_writer",
            input
                .store
                .refresh_session(
                    binding,
                    SessionSecret::parse(fresh[n / 4 * 2 + (n % 4) / 2].expose().into())?,
                    deadline(),
                )
                .await
                .map(drop),
        ),
    };
    classify(work, operation, result)
}

fn classify(
    work: Work,
    operation: &'static str,
    result: Result<(), AuthorityError>,
) -> anyhow::Result<(&'static str, &'static str)> {
    let outcome = match result {
        Ok(()) => "ok",
        Err(AuthorityError::Rejected) if operation == "failed_password" || work == Work::Active => {
            "credential_rejected"
        }
        Err(AuthorityError::RateLimited { .. }) if work == Work::Password => "rate_limited",
        Err(AuthorityError::Busy) if work == Work::Password || operation == "healthy_login" => {
            "password_busy"
        }
        Err(AuthorityError::RolledBack(StorageFailure::Transient))
            if work == Work::Trust || work == Work::Password =>
        {
            "transient_rollback"
        }
        Err(e) => return Err(e.into()),
    };
    if operation == "failed_password" {
        anyhow::ensure!(outcome != "ok");
    }
    Ok((operation, outcome))
}

#[cfg(not(feature = "measure-allocations"))]
async fn allocated<F: Future>(_: bool, future: F) -> (F::Output, u64, u64) {
    (future.await, 0, 0)
}

#[cfg(feature = "measure-allocations")]
async fn allocated<F: Future>(trace: bool, future: F) -> (F::Output, u64, u64) {
    if !trace {
        return (future.await, 0, 0);
    }
    let mut future = std::pin::pin!(future);
    let mut calls = 0;
    let mut bytes = 0;
    let result = std::future::poll_fn(|cx| {
        let mut poll = std::task::Poll::Pending;
        let info = allocation_counter::measure(|| poll = future.as_mut().poll(cx));
        calls += info.count_total;
        bytes += info.bytes_total;
        poll
    })
    .await;
    (result, calls, bytes)
}

#[allow(
    clippy::too_many_arguments,
    reason = "fixed paired experiment coordinates"
)]
async fn round(
    f: &Fixture,
    input: &Inputs<'_>,
    work: Work,
    lanes: usize,
    count: usize,
    trace: bool,
) -> anyhow::Result<serde_json::Value> {
    if work == Work::Password {
        f.reset_attempts().await?;
        for &tenant in input.trust.keys() {
            sqlx::query("INSERT INTO identity_authority.attempts SELECT $1::uuid,'cap:'||i,1,clock_timestamp()+interval '1 hour' FROM generate_series(1,9990) i")
                .bind(tenant.to_string()).execute(&f.owner).await?;
        }
    }
    let fresh = sessions(f, input, work, count).await?;
    let cancel = Default::default();
    let end = deadline();
    let control = rss_audit_postgres::Control::new(&Timer, end, end, &cancel);
    let held = if matches!(work, Work::Password | Work::Trust) {
        Some(
            f.audit_budget
                .reserve(
                    8,
                    1024 * 1024 - if work == Work::Password { 1200 } else { 600 },
                    &control,
                )
                .await?,
        )
    } else {
        None
    };
    let start = clock_us(f).await?;
    let allocations = std::env::var_os("RSS_MIX_ALLOCATIONS").is_some();
    let started = Instant::now();
    let rows = stream::iter(0..count)
        .map(|n| {
            let fresh = &fresh;
            async move {
                // One product trust publisher per tenant. Hold configuration stable across its
                // reconciliation. Failed admission preserves the previous fingerprint.
                let mut state=if work==Work::Trust && n%2==0 {
                    let i=(n/4+n%4)%input.subjects.len();
                    Some(input.trust[&input.subjects[i].key.tenant].lock().await)
                }else{None};
                let t = Instant::now();
                let future = request(input, work, n, fresh,state.as_deref_mut());
                let ((result, allocs, bytes), plan) = if trace {
                    let (result, plan) = mixed_plan::measure(future).await;
                    ((result, 0, 0), plan)
                } else {
                    (
                        allocated(allocations, future).await,
                        serde_json::Value::Null,
                    )
                };
                let (op, outcome) = result?;
                if trace {
                    anyhow::ensure!(plan["wire_rows"].as_u64().unwrap_or(0)>0 && plan["plans"].as_u64().unwrap_or(0)>0,
                        "missing SQLx diagnostic overlay or PG plans; run the paired measurement driver");
                    if (op=="reconcile" || op=="healthy_login" || op=="audit_writer") && outcome=="ok" {
                        anyhow::ensure!(plan["prepared_bytes"].as_u64().unwrap_or(0)>0,"successful writer did not emit prepared Audit bytes");
                    }
                }
                anyhow::Ok(json!([
                    n,
                    op,
                    outcome,
                    t.elapsed().as_micros(),
                    allocs,
                    bytes,
                    plan
                ]))
            }
        })
        .buffer_unordered(lanes)
        .try_collect::<Vec<_>>()
        .await?;
    let wall = started.elapsed().as_micros();
    if work == Work::Directory && lanes == 1 {
        anyhow::ensure!(
            rows.iter().any(|r| r[1] == "healthy_login" && r[2] == "ok"),
            "unpressured login control never committed"
        );
    }
    let stop = clock_us(f).await?;
    drop(held);
    Ok(
        json!({"db":f.database,"work":format!("{work:?}"),"lanes":lanes,"start_us":start,"end_us":stop,"wall_us":wall,"rows":rows}),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared fixed benchmark fixture and dimensions"
)]
pub(super) async fn run(
    f: &Fixture,
    runtime: &Arc<PgRuntime>,
    config: AuthorityConfig,
    store: &Authority,
    fed: &Federation,
    all: &[Subject],
    dist: Distribution,
    ledger: bool,
    trace: bool,
) -> anyhow::Result<()> {
    let subjects = match dist {
        Distribution::Single => &all[..1],
        _ => all,
    };
    let other = Authority::connect_runtime(
        runtime.clone(),
        Arc::new(PasswordKdf::new(
            NonZeroUsize::MIN,
            (128u64 * 1024 * 1024).try_into()?,
        )?),
        config.with_oidc(oidc::ScriptedOidc::new(false)),
        binding(f.key.tenant),
        f.policy.clone(),
        deadline(),
    )
    .await?;
    let mut credentials = vec![];
    for s in subjects {
        let issued = store
            .login_local(
                binding(s.key.tenant),
                login(&s.name),
                password(),
                source(),
                None,
                deadline(),
            )
            .await?;
        f.policy
            .managers
            .write()
            .map_err(|_| anyhow::anyhow!("fixture policy lock"))?
            .push(s.key);
        credentials.push(oidc::secret(&issued));
    }
    let input = Inputs {
        store,
        trusted: fed,
        withdrawn: oidc::service_on(other, oidc::settings().redirect_uri()),
        subjects,
        credentials,
        trust: subjects
            .iter()
            .map(|s| (s.key.tenant, tokio::sync::Mutex::new(true)))
            .collect(),
    };
    let diagnostic = trace || std::env::var_os("RSS_MIX_ALLOCATIONS").is_some();
    for work in [Work::Directory, Work::Active, Work::Trust, Work::Password] {
        for lanes in [1, 8, 16] {
            round(f, &input, work, lanes, 16, false).await?;
            for rep in 0..if diagnostic { 1 } else { 3 } {
                let sample = round(
                    f,
                    &input,
                    work,
                    lanes,
                    if diagnostic { 32 } else { 160 },
                    trace,
                )
                .await?;
                println!(
                    "IDENTITY_MIX {}",
                    json!({"distribution":format!("{dist:?}"),"ledger":ledger,"trace":trace,"round":rep,"sample":sample})
                );
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "paired Identity mixed workload on three fixed revisions"]
async fn mixed_load() -> anyhow::Result<()> {
    anyhow::ensure!(
        std::env::var_os("RSS_MIX_ALLOCATIONS").is_some() == cfg!(feature = "measure-allocations"),
        "allocation sampling requires its dedicated Cargo feature and environment"
    );
    let network = testkit::bridge_network("identity-mixed").await?;
    let pg = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "identity-pg",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let trace = std::env::var_os("RSS_AUTH_TRACE").is_some();
    for ledger in [false, true] {
        for dist in [
            Distribution::Single,
            Distribution::SameTenant,
            Distribution::MultiTenant,
        ] {
            run_fixture(
                &pg,
                ledger,
                matches!(dist, Distribution::MultiTenant),
                trace,
                Some(dist),
            )
            .await?;
        }
    }
    if trace {
        let result = std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/support/measure/mixed_trace.py"
            ))
            .arg(network.name())
            .status()?;
        anyhow::ensure!(result.success(), "mixed PG trace extraction failed");
    }
    Ok(())
}
