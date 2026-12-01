//! Bounded process-memory sampling for fixture-driven capacity experiments.
use anyhow::{Context, ensure};
use std::{future::Future, process::Stdio, time::Duration};
use tokio::{
    io::AsyncReadExt as _,
    process::{Child, Command},
};

const RSS_PROCESS_TIMEOUT: Duration = Duration::from_secs(5);
const RSS_OUTPUT_LIMIT: usize = 64;

/// Read this process's resident memory in KiB, or return None on cancellation.
pub async fn sample_rss_kib(cancelled: impl Future<Output = ()>) -> anyhow::Result<Option<u64>> {
    let mut child = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    read_rss(&mut child, cancelled, RSS_PROCESS_TIMEOUT).await
}

async fn read_rss(
    child: &mut Child,
    cancelled: impl Future<Output = ()>,
    timeout: Duration,
) -> anyhow::Result<Option<u64>> {
    let mut stdout = child
        .stdout
        .take()
        .context("missing RSS probe stdout")?
        .take(RSS_OUTPUT_LIMIT as u64);
    let mut bytes = Vec::new();
    let operation = tokio::time::timeout(timeout, async {
        let (status, _) = tokio::try_join!(child.wait(), stdout.read_to_end(&mut bytes))?;
        Ok::<_, std::io::Error>(status)
    });
    let completion = tokio::select! {
        biased;
        () = cancelled => Ok(None),
        result = operation => result.context("RSS probe timed out").and_then(|status| status.map(Some).map_err(Into::into)),
    };
    drop(stdout);
    if !matches!(completion, Ok(Some(_))) {
        tokio::time::timeout(RSS_PROCESS_TIMEOUT, child.kill())
            .await
            .context("timed out reaping RSS probe")?
            .context("kill and reap RSS probe")?;
    }
    let Some(status) = completion? else {
        return Ok(None);
    };
    ensure!(status.success(), "RSS probe exited with {status}");
    ensure!(
        bytes.len() < RSS_OUTPUT_LIMIT,
        "RSS probe returned oversized output"
    );
    Ok(Some(std::str::from_utf8(&bytes)?.trim().parse()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stalled_probe() -> std::io::Result<Child> {
        Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
    }

    #[tokio::test]
    async fn timed_out_rss_probe_is_reaped() -> anyhow::Result<()> {
        let mut child = stalled_probe()?;
        let error = read_rss(
            &mut child,
            std::future::pending(),
            Duration::from_millis(25),
        )
        .await
        .err()
        .context("stalled probe unexpectedly finished")?;
        assert!(
            error.to_string().contains("RSS probe timed out"),
            "{error:#}"
        );
        assert!(child.id().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_rss_probe_is_reaped() -> anyhow::Result<()> {
        let mut child = stalled_probe()?;
        let result = read_rss(&mut child, tokio::task::yield_now(), RSS_PROCESS_TIMEOUT).await;
        assert!(result?.is_none());
        assert!(child.id().is_none());
        Ok(())
    }
}
