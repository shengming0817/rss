use super::pg_clock::TestClock;
use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;
use rss_request_context::Clock;
use serde_json::{Value, json};

async fn advance(c: &Caller, s: Scope, old: Coordinate, next: Coordinate) -> Result<()> {
    c.attempt(s, move |st, tx| {
        Box::pin(async move { st.advance(tx, s, old, next).await })
    })
    .await?
    .into_result()?;
    Ok(())
}
async fn waiting_peer(
    db: &Db<'_>,
    c: &Caller,
    s: Scope,
    old: Coordinate,
    next: Coordinate,
) -> Result<u128> {
    let mut gate = db.owner.begin().await?;
    let pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM rss_device_command.authorities
         WHERE tenant_id=$1::uuid AND device_id=$2::uuid FOR UPDATE",
    )
    .bind(s.tenant().to_string())
    .bind(s.device().as_uuid().to_string())
    .fetch_one(&mut *gate)
    .await?;
    let observe = async {
        let writer = super::barrier::waiting(&db.owner, pid, None).await?;
        let release = async {
            super::barrier::waiting(&db.owner, writer, None).await?;
            let start = TestClock.now();
            gate.commit().await?;
            anyhow::Ok(start)
        };
        let peer = async {
            c.exact(s, &[]).await?;
            anyhow::Ok(TestClock.now())
        };
        let (start, end) = tokio::try_join!(release, peer)?;
        anyhow::Ok(end.saturating_duration_since(start).as_micros())
    };
    let ((), wait) = tokio::try_join!(advance(c, s, old, next), observe)?;
    Ok(wait)
}
#[tokio::test]
#[ignore = "explicit same-load comparison of authority time, WAL and peer wait"]
async fn takeover_under_fixed_load() -> Result<()> {
    let params: Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
    let baseline = params["baseline"].as_str().context("baseline SHA")?;
    ensure!(
        baseline.len() == 40 && baseline.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected full baseline SHA"
    );
    let config = &params["configuration"];
    let page = BatchLimit::new(u16::try_from(
        config["page_size"]
            .as_u64()
            .context("configuration.page_size")?,
    )?)?;
    let pg_version = config["pg_version_num"]
        .as_i64()
        .context("configuration.pg_version_num")?;
    let loads = params["load"]["active"]
        .as_array()
        .context("load.active")?
        .iter()
        .map(|v| i32::try_from(v.as_u64().context("unsigned active count")?).map_err(Into::into))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !loads.is_empty() && loads.len() <= 6 && loads.iter().all(|n| (0..=1024).contains(n)),
        "expected 1..6 loads of 0..1024 active commands"
    );
    let mut samples = Vec::new();
    run(async |db| {
        let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
            .fetch_one(&db.owner)
            .await?;
        ensure!(
            pg_version == i64::from(version),
            "PostgreSQL version differs from configuration"
        );
        let caller = Caller::connect(db.pg, "device_runtime", DOMAIN, page).await?;
        for (index, n) in loads.into_iter().enumerate() {
            for contended in [false, true] {
                let device = format!(
                    "550e8400-e29b-41d4-a716-{:012}",
                    2 * index + usize::from(contended)
                );
                let metrics = sample(db, &caller, scope(TENANT, &device)?, n, contended).await?;
                let sample = json!({
                    "measurement": "authority-cost", "parameters": params,
                    "active": n, "contended": contended, "result": metrics,
                });
                println!("{sample}");
                samples.push(sample);
            }
        }
        caller.runtime.close().await;
        Ok(())
    })
    .await?;
    if let Some(dir) = std::env::var_os("CI_ARTIFACTS") {
        let root = std::process::Command::new("/usr/bin/git")
            .args(["rev-parse", "--show-toplevel"])
            .output()?;
        ensure!(root.status.success(), "cannot resolve measurement checkout");
        let root = std::path::Path::new(std::str::from_utf8(&root.stdout)?.trim());
        let dir = root.join(dir);
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(dir.join("build/manifest.json"))?)?;
        let candidate = manifest["plan"]["sha"]
            .as_str()
            .context("missing archive revision")?;
        let receipts = root.join(".local-ci-runs/device-command-authority");
        std::fs::create_dir_all(&receipts)?;
        let run_id = std::env::var("RSS_TEST_RUN_ID")?;
        ensure!(
            run_id.starts_with("rss-")
                && run_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid launcher run ID"
        );
        let target = receipts.join(format!("{candidate}-{run_id}.json"));
        let data = json!({"candidate":candidate,"samples":samples});
        let file = std::fs::File::create_new(&target)?;
        serde_json::to_writer_pretty(file, &data)?;
        println!("authority measurement receipt {}", target.display());
    }
    Ok(())
}

async fn sample(
    db: &Db<'_>,
    caller: &Caller,
    scope: Scope,
    count: i32,
    contended: bool,
) -> Result<Value> {
    let old = Coordinate::new(1, 1)?;
    let next = Coordinate::new(1, 2)?;
    caller.initialize(scope, old).await?;
    seed_rows(db, scope, count, false).await?;
    let metrics = if contended {
        json!({"release_to_peer_us":waiting_peer(db,caller,scope,old,next).await?})
    } else {
        let lsn: String = sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text")
            .fetch_one(&db.owner)
            .await?;
        let start = TestClock.now();
        advance(caller, scope, old, next).await?;
        let elapsed = TestClock.now().saturating_duration_since(start).as_micros();
        let wal: i64 = sqlx::query_scalar(
            "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::pg_lsn)::bigint",
        )
        .bind(lsn)
        .fetch_one(&db.owner)
        .await?;
        json!({"commit_us":elapsed,"wal_bytes":wal})
    };
    let superseded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_device_command.commands
        WHERE tenant_id=$1::uuid AND device_id=$2::uuid AND status='superseded'",
    )
    .bind(scope.tenant().to_string())
    .bind(scope.device().as_uuid().to_string())
    .fetch_one(&db.owner)
    .await?;
    ensure!(superseded == i64::from(count), "incomplete takeover");
    Ok(metrics)
}
