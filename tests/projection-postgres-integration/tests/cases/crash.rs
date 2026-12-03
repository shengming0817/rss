use super::{barrier, pg, support::*};
use anyhow::{Context as _, ensure};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

#[tokio::test]
async fn terminating_the_worker_discards_its_staged_effect() -> anyhow::Result<()> {
    prove(kill_worker).await
}
async fn kill_worker(db: &crate::pg::Database, f: &Fixture) -> anyhow::Result<()> {
    let input = testkit::example_process::pg_input(&db.tls, "proof_writer", pg::TENANT);
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "crash_worker::hold_staged_effect",
            "--ignored",
            "--nocapture",
        ])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let observed=async {
            let mut stdin=child.stdin.take().context("missing child stdin")?;
            stdin.write_all(&serde_json::to_vec(&input)?).await?;
            drop(stdin);
            tokio::time::timeout(Duration::from_secs(10),async {
                loop {
                    ensure!(child.try_wait()?.is_none(),"child ended before staging the write");
                    let pid=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE application_name='projection-crash-child' AND state='idle in transaction' AND query LIKE 'INSERT INTO public.business_changes%'")
                        .fetch_optional(&db.admin).await?;
                    if let Some(pid)=pid { durable(&db.admin,None,&[],&[]).await?; return anyhow::Ok(pid) }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.context("child never staged its effect")?
        }.await;
    let before_kill = child.try_wait()?;
    if before_kill.is_none() {
        child.start_kill()?;
    }
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .context("child was not reaped")??;
    let pid = observed?;
    ensure!(
        before_kill.is_none(),
        "child exited before the parent killed it: {status}"
    );
    #[cfg(unix)]
    ensure!(
        std::os::unix::process::ExitStatusExt::signal(&status) == Some(libc::SIGKILL),
        "expected SIGKILL, got {status}"
    );
    #[cfg(windows)]
    ensure!(
        status.code() == Some(1),
        "unexpected TerminateProcess status {status}"
    );
    barrier::wait_retired(&db.admin, pid).await?;
    let worker = f.worker(Write).await?;
    let c = f.control();
    let prior = worker.checkpoint(&c).await?.position;
    assert_eq!(prior, None);
    f.receipt("paused", prior, false).await?;
    durable(&db.admin, None, &[], &[]).await?;
    assert_eq!(
        worker.execute(prior, &f.event(0, "paused")?, &c).await?,
        ApplyOutcome::Applied
    );
    durable(&db.admin, Some(0), &["paused"], &["paused"]).await
}
