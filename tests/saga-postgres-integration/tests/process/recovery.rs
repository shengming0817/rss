use crate::{
    core_fixture::definition,
    effect::{Input, READY, Remote},
    pg,
    support::*,
};
use anyhow::{Context, Result, ensure};
use rss_saga::{Phase, Scope};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    process::{Child, Command},
};

async fn observe(
    child: &mut Child,
    input: &Input,
    db: &pg::Database,
    s: Scope,
    d: &rss_saga::Definition,
    remote: &Remote,
) -> Result<String> {
    let mut stdin = child.stdin.take().context("missing worker input pipe")?;
    stdin.write_all(&serde_json::to_vec(input)?).await?;
    stdin.shutdown().await?;
    drop(stdin);
    let stdout = child.stdout.take().context("missing readiness pipe")?;
    let mut lines = BufReader::new(stdout).lines();
    loop {
        let line = lines
            .next_line()
            .await?
            .context("child exited before the external write")?;
        if line == READY {
            break;
        }
    }
    assert_forward(db, s, d, false).await?;
    remote
        .read(&d.effect_key(s, 0, Phase::Forward)?)
        .await?
        .context("Redis did not retain the observed effect")
}
async fn interrupt(
    input: &Input,
    db: &pg::Database,
    s: Scope,
    d: &rss_saga::Definition,
    remote: &Remote,
) -> Result<String> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "worker::interrupted", "--ignored", "--nocapture"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let observed = tokio::time::timeout(
        Duration::from_secs(25),
        observe(&mut child, input, db, s, d, remote),
    )
    .await
    .context("child readiness timed out")
    .and_then(|r| r);
    let killed = async {
        if child.try_wait()?.is_some() {
            anyhow::bail!("worker exited before kill")
        }
        child.start_kill()?;
        let status = child.wait().await?;
        #[cfg(unix)]
        ensure!(
            std::os::unix::process::ExitStatusExt::signal(&status) == Some(libc::SIGKILL),
            "worker termination: {status}"
        );
        #[cfg(windows)]
        ensure!(status.code() == Some(1), "worker termination: {status}");
        anyhow::Ok(())
    };
    let reaped = tokio::time::timeout(Duration::from_secs(5), killed)
        .await
        .context("child reap timeout")
        .and_then(|r| r);
    if let Err(e) = reaped {
        anyhow::bail!(
            "worker termination failed: {e:#}; observation={:?}",
            observed.as_ref().err()
        )
    }
    observed
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_loss_after_external_write() -> Result<()> {
    let redis = tokio::time::timeout(Duration::from_secs(240), testkit::managed_redis())
        .await
        .context("Redis preparation deadline")?
        .context("Redis preparation")?;
    let result = pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let d = definition(&["one"])?;
        let s = scope()?;
        let before = store(db, &run).await?;
        register(&before, s, &d, &run).await?;
        let input = Input {
            login: db.login.clone(),
            instance: s.id(),
            redis: redis.url().to_owned(),
        };
        let observer = Remote::open(redis.url(), false).await?;
        let value = interrupt(&input, db, s, &d, &observer).await?;
        assert_forward(db, s, &d, false).await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let expired: bool = sqlx::query_scalar(
                    "SELECT lease_token IS NOT NULL AND expires_at<=clock_timestamp()
                  FROM rss_saga.instances WHERE saga_id=$1",
                )
                .bind(s.id())
                .fetch_one(&db.admin)
                .await?;
                if expired {
                    return anyhow::Ok(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("dead worker lease did not expire")??;
        let (executor, witness) = single(
            store(db, &run).await?,
            &d,
            Remote::open(redis.url(), false).await?,
        )?;
        let result = executor
            .run(s, 1, &c)
            .await?
            .success
            .context("probe did not settle the pending intent")?;
        ensure!(executor.success_receipt(&result, &witness, &c).await? == value);
        ensure!(observer.read(&d.effect_key(s, 0, Phase::Forward)?).await? == Some(value));
        assert_forward(db, s, &d, true).await
    })
    .await;
    let cleanup = tokio::time::timeout(Duration::from_secs(15), redis.remove())
        .await
        .context("Redis removal deadline")
        .and_then(|result| result.context("Redis removal"));
    if let Err(error) = cleanup {
        anyhow::bail!("Redis cleanup: {error:#}; scenario={result:?}");
    }
    result
}
