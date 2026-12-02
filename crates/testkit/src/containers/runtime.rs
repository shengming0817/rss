use super::{ContainerAsync, Result};
use testcontainers::ImageExt as _;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerRequest, Image};
use tokio::io::AsyncReadExt as _;

use super::CONTAINER_COMMAND_OUTPUT_LIMIT_BYTES;

#[allow(clippy::disallowed_methods)]
// reason: fixture owner measures bounded resource operations.
pub(super) async fn start<I, T>(image: T) -> Result<ContainerAsync<I>>
where
    I: Image,
    T: Into<ContainerRequest<I>> + Send,
{
    start_with(image.into(), async |request| Ok(request.start().await?)).await
}

pub(super) async fn start_with<I: Image, R>(
    mut request: ContainerRequest<I>,
    launch: impl AsyncFnOnce(ContainerRequest<I>) -> Result<R>,
) -> Result<R> {
    if let Ok(run) = std::env::var("RSS_TEST_RUN_ID") {
        anyhow::ensure!(super::is_safe_label_token(&run), "invalid fixture run ID");
        request = request.with_label("rss.test-run", run);
    }
    let image = format!("{}:{}", request.image().name(), request.image().tag());
    let mut preparation = Stage::new("image", request.image().name(), 0);
    let prepared: Result<()> = async {
        let present = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new("docker")
                .args(["image", "inspect", &image])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        if !present.success() {
            let pulled = tokio::time::timeout(
                std::time::Duration::from_secs(110),
                tokio::process::Command::new("docker")
                    .args(["pull", &image])
                    .kill_on_drop(true)
                    .status(),
            )
            .await??;
            anyhow::ensure!(pulled.success(), "fixture image preparation failed");
        }
        Ok(())
    }
    .await;
    preparation.finish(prepared.is_ok());
    drop(preparation);
    prepared?;
    let mut startup = Stage::new("start-ready", request.image().name(), 1);
    let container =
        tokio::time::timeout(std::time::Duration::from_secs(110), launch(request)).await;
    startup.finish(matches!(&container, Ok(Ok(_))));
    container?
}

/// Dropping a cancelled resource future still records its elapsed time and attempted starts.
pub(super) struct Stage {
    phase: &'static str,
    provider: String,
    started: std::time::Instant,
    attempts: u32,
    outcome: &'static str,
}
impl Stage {
    #[allow(clippy::disallowed_methods)]
    // reason: fixture lifecycle instrumentation measures elapsed time.
    pub(super) fn new(phase: &'static str, provider: &str, attempts: u32) -> Self {
        Self {
            phase,
            provider: provider.into(),
            started: std::time::Instant::now(),
            attempts,
            outcome: "cancelled",
        }
    }
    pub(super) fn finish(&mut self, success: bool) {
        self.outcome = if success { "success" } else { "error" };
    }
}
impl Drop for Stage {
    #[allow(clippy::disallowed_methods)]
    // reason: record elapsed resource time even when its future is cancelled.
    fn drop(&mut self) {
        if metric(
            self.phase,
            &self.provider,
            self.started.elapsed().as_secs_f64(),
            self.attempts,
            self.outcome,
        )
        .is_err()
        {
            // The sibling remains writable when the metric directory itself fails.
            if let Ok(path) = std::env::var("RSS_TEST_METRICS_DIR") {
                let _ = std::fs::write(
                    std::path::Path::new(&path).with_extension("incomplete"),
                    b"incomplete\n",
                );
            }
            eprintln!("testkit: fixture metrics incomplete (write failed)");
        }
    }
}

pub(super) async fn run_container_command(
    container: &impl ContainerId,
    operation: &'static str,
    command: &[&str],
) -> Result<()> {
    let output = run_container_command_output(container, operation, command).await?;
    if output.exit_code == Some(0) {
        Ok(())
    } else {
        Err(output.failure(operation))
    }
}

pub(super) struct ContainerCommandOutput {
    pub(super) exit_code: Option<i64>,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

impl ContainerCommandOutput {
    pub(super) fn failure(&self, operation: &'static str) -> anyhow::Error {
        anyhow::anyhow!(
            "container fixture '{operation}' initialization command failed (exit={:?}, stdout_bytes={}, stderr_bytes={})",
            self.exit_code,
            self.stdout.len(),
            self.stderr.len()
        )
    }
}

/// The launcher owns shared containers; children retain only a management endpoint.
pub(super) enum Container<I: Image> {
    Owned(Box<ContainerAsync<I>>),
    Shared(String),
}
pub(super) trait ContainerId {
    fn container_id(&self) -> &str;
}
impl<I: Image> ContainerId for ContainerAsync<I> {
    fn container_id(&self) -> &str {
        self.id()
    }
}
impl<I: Image> ContainerId for Container<I> {
    fn container_id(&self) -> &str {
        match self {
            Self::Owned(c) => c.id(),
            Self::Shared(id) => id,
        }
    }
}
impl<T: ContainerId> ContainerId for Box<T> {
    fn container_id(&self) -> &str {
        (**self).container_id()
    }
}

pub(super) async fn run_container_command_output(
    container: &impl ContainerId,
    operation: &'static str,
    command: &[&str],
) -> Result<ContainerCommandOutput> {
    run_command_output(
        tokio::process::Command::new("docker")
            .args(["exec", container.container_id()])
            .args(command),
        operation,
    )
    .await
}

pub(super) async fn run_command_output(
    command: &mut tokio::process::Command,
    operation: &'static str,
) -> Result<ContainerCommandOutput> {
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let collect = async {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let out = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("missing command stdout"))?;
        let err = child
            .stderr
            .take()
            .ok_or_else(|| anyhow::anyhow!("missing command stderr"))?;
        let (a, b) = tokio::join!(
            read_bounded(out, &mut stdout),
            read_bounded(err, &mut stderr)
        );
        a?;
        b?;
        let status = child.wait().await?;
        Ok::<_, anyhow::Error>(ContainerCommandOutput {
            exit_code: status.code().map(i64::from),
            stdout: bounded_command_output(stdout),
            stderr: bounded_command_output(stderr),
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), collect)
        .await
        .map_err(|_| anyhow::anyhow!("container fixture '{operation}' command deadline elapsed"))?
}

pub(super) fn bounded_command_output(mut bytes: Vec<u8>) -> String {
    let truncated = bytes.len() > CONTAINER_COMMAND_OUTPUT_LIMIT_BYTES;
    bytes.truncate(CONTAINER_COMMAND_OUTPUT_LIMIT_BYTES);
    let mut output = String::from_utf8_lossy(&bytes).into_owned();
    output.retain(|character| character == '\n' || character == '\t' || !character.is_control());
    if truncated {
        output.push_str("\n[rss-testkit: command output truncated]");
    }
    output
}

pub(super) fn metric(
    phase: &str,
    provider: &str,
    seconds: f64,
    attempts: u32,
    outcome: &str,
) -> Result<()> {
    use std::io::Write as _;
    // Only threads in this process share a file; no cross-process lock or polling.
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Ok(path) = std::env::var("RSS_TEST_METRICS_DIR") {
        let _guard = WRITER
            .lock()
            .map_err(|_| anyhow::anyhow!("metric writer poisoned"))?;
        let directory = std::path::Path::new(&path);
        std::fs::create_dir_all(directory)?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join(format!("{}.jsonl", std::process::id())))?;
        let mut record = serde_json::to_vec(
            &serde_json::json!({"phase": phase, "provider": provider, "seconds": seconds, "attempts": attempts, "starts": if outcome == "success" { attempts } else { 0 }, "outcome": outcome}),
        )?;
        record.push(b'\n');
        file.write_all(&record)?;
    }
    eprintln!(
        "testkit: phase={phase} provider={provider} seconds={seconds:.3} attempts={attempts} outcome={outcome}"
    );
    Ok(())
}

async fn read_bounded(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    output: &mut Vec<u8>,
) -> Result<()> {
    let mut buffer = [0; 4096];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        let retain =
            count.min((CONTAINER_COMMAND_OUTPUT_LIMIT_BYTES + 1).saturating_sub(output.len()));
        output.extend_from_slice(&buffer[..retain]);
    }
}
