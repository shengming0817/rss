use super::*;
use anyhow::{Context, ensure};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
#[tokio::test]
#[ignore = "explicit matched workload and baseline"]
async fn resident_pages_and_resolver_transfer() -> anyhow::Result<()> {
    let params: Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
    let sha = params["baseline"]
        .as_str()
        .context("expected baseline commit")?;
    ensure!(
        sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid baseline SHA"
    );
    let pages = usize::try_from(params["load"]["pages"].as_u64().context("missing pages")?)?;
    ensure!(
        matches!(pages, 1 | 2),
        "supported resident page counts: 1, 2"
    );
    let shape = params["load"]["shape"]
        .as_str()
        .context("expected small, large or mixed")?;
    let mode = params["configuration"]["mode"]
        .as_str()
        .context("expected reference or local")?;
    pg::prove(SCHEMAS, async |db| {
        run(db, &params, shape, mode, pages).await
    })
    .await
}

async fn run(
    db: &pg::Database,
    params: &Value,
    shape: &str,
    mode: &str,
    pages: usize,
) -> anyhow::Result<()> {
    let pg_version: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
            .fetch_one(&db.admin)
            .await?;
    ensure!(
        params["configuration"]["pg_version_num"] == pg_version
            && params["configuration"]["pool_connections"]
                == db.writer.options().get_max_connections(),
        "configuration differs from live database"
    );
    seed_in_child(db, shape).await?;
    let rows: (i64, i64) = sqlx::query_as(
        "SELECT count(*), sum(octet_length(raw))::bigint FROM rss_observation.batches",
    )
    .fetch_one(&db.admin)
    .await?;
    let bytes = u64::try_from(rows.1)?;
    let id = transfer::container(db).await?;
    let sample = transfer::sample(db, &id, mode, pages, true).await?;
    ensure!(
        sample.logical == bytes * pages as u64
            && sample.source_bytes > 0
            && sample.resolve_bytes > 0
            && sample.rss.iter().all(Option::is_some),
        "incomplete workload or observation"
    );
    let revision = tokio::process::Command::new("/usr/bin/git")
        .args(["rev-parse", "HEAD"])
        .output()
        .await?;
    ensure!(revision.status.success(), "missing measurement revision");
    let revision = String::from_utf8(revision.stdout)?;
    let result = json!({"revision":revision.trim(),"workload":"same-tenant-resident-prefix-v1","rows_per_page":rows.0,
        "parameters":params,"page_bytes":Batch::MAX_ENCODED_BYTES,"result":sample.json()});
    if let Some(artifacts) = std::env::var_os("CI_ARTIFACTS") {
        let directory = std::path::PathBuf::from(artifacts).join("results/providers");
        std::fs::create_dir_all(&directory)?;
        std::fs::write(
            directory.join("observation-measurement.json"),
            serde_json::to_vec_pretty(&result)?,
        )?;
    }
    println!("{result}");
    Ok(())
}

async fn seed_in_child(db: &pg::Database, shape: &str) -> anyhow::Result<()> {
    let input = testkit::example_process::pg_input(&db.tls, "proof_writer", pg::TENANT);
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "measurement_worker::seed",
            "--ignored",
            "--nocapture",
        ])
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let seed = async {
        let mut stdin = child.stdin.take().context("missing seed stdin")?;
        stdin
            .write_all(&serde_json::to_vec(&(input, shape))?)
            .await?;
        drop(stdin);
        let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
            .await
            .context("seed process timed out")??;
        ensure!(status.success(), "seed exited with {status}");
        Ok(())
    }
    .await;
    if child.try_wait()?.is_none() {
        tokio::time::timeout(Duration::from_secs(5), child.kill())
            .await
            .context("reaping seed")??;
    }
    seed
}
