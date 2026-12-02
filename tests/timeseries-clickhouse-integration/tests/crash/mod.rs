use super::*;
use tokio::io::AsyncWriteExt;
#[tokio::test]
async fn fresh_owner_recovers_after_writer_process_exits() -> anyhow::Result<()> {
    prove("ch-crash", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let relay = Relay::new(f.ch).await?;
        let mut gate = relay.gate(Point::RawInsert, Stage::After).await;
        let p = f.pg.params();
        let input = serde_json::json!({"host":p.host,"port":p.port,"database":p.database,"pg_ca":f.pg.ca_pem(),"endpoint":relay.endpoint,"ca":relay.ca});
        let mut child = tokio::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "crash_child::write", "--ignored", "--nocapture"])
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or(Error::Invariant)?;
        stdin.write_all(&serde_json::to_vec(&input)?).await?;
        drop(stdin);
        tokio::select! {status=child.wait()=>anyhow::bail!("writer exited before durable insert: {status:?}"),r=gate.wait()=>r?}
        let b = stream_batch(&d, "source", "crash", 1)?;
        let q = authorized_receipt(&b)?;
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw").await?.trim(),
            "1"
        );
        assert_eq!(
            f.store.progress(&q, deadline()?).await?,
            ProjectionProgress::Prepared
        );
        child.start_kill()?;
        let status = child.wait().await?;
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(),Some(9),"expected SIGKILL, observed {status}");
        }
        #[cfg(not(unix))]
        assert!(!status.success(),"expected termination, observed {status}");
        drop(gate.release());
        let reopened = f.reopen().await?;
        assert!(matches!(
            reopened.receipt(&q, deadline()?).await?,
            Lookup::NotVisible
        ));
        assert!(f.read(&d).await?.rows.is_empty());
        let receipt = confirmed(
            reopened
                .recover(&d.spec().scope, &authority(TENANT)?, deadline()?)
                .await?,
        )?
        .ok_or(Error::Invariant)?;
        let Outcome::Replay(replay) = f.write(&b).await? else {
            anyhow::bail!("batch admitted again")
        };
        same_receipt(&replay, &receipt);
        assert_eq!(receipt.identity().digest, b.digest()?);
        assert_eq!(f.read(&d).await?.rows.len(), 1);
        Ok(())
    })
    .await
}
