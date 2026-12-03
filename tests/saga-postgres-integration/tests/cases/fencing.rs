use crate::{
    core_fixture::{definition, read_budget},
    pg,
    support::*,
};
use anyhow::{Context, Result, ensure};
use rss_saga::{ErrorKind, Lease, Store};
use std::time::Duration;

#[tokio::test]
async fn late_completion_and_release_cannot_overwrite_successor() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let s = scope()?;
        let d = definition(&["one"])?;
        let paused = PausedStep::default();
        let (a, _) = single(store(db, &run).await?, &d, paused.clone())?;
        register(a.store(), s, &d, &run).await?;
        let b = store(db, &run).await?;
        let takeover = async {
            paused.entered.notified().await;
            let (token, epoch): (uuid::Uuid, i64) =
                sqlx::query_as("SELECT lease_token,epoch FROM rss_saga.instances WHERE saga_id=$1")
                    .bind(s.id())
                    .fetch_one(&db.admin)
                    .await?;
            let old = Lease::from_provider(s, token, epoch)?;
            let blocked = b
                .claim(s, Duration::from_secs(30), &c)
                .await
                .err()
                .context("claimed a live lease")?;
            ensure!(
                blocked.kind() == ErrorKind::Fenced
                    && blocked.diagnostic().and_then(|d| d.sqlstate()) == Some("RS001"),
                "live claim: {blocked:?}"
            );
            ensure!(b.snapshot(&old, read_budget()?, &c).await?.revision() == 1);
            let expired = sqlx::query("UPDATE rss_saga.instances SET expires_at=clock_timestamp() WHERE saga_id=$1 AND lease_token=$2 AND epoch=$3")
                .bind(s.id()).bind(token).bind(epoch).execute(&db.admin).await?;
            ensure!(expired.rows_affected() == 1);
            let refused = b.renew(&old, Duration::from_secs(30), &c).await.err().context("revived expired lease")?;
            ensure!(refused.kind()==ErrorKind::Fenced && refused.diagnostic().and_then(|d|d.sqlstate())==Some("RS001"));
            assert_forward(db,s,&d,false).await?;
            let successor = b.claim(s, Duration::from_secs(30), &c).await?;
            ensure!(successor.epoch() > epoch && successor.token() != token);
            paused.finish.notify_one();
            anyhow::Ok((old, successor))
        };
        let (error, (old, successor)) = tokio::try_join!(
            async { anyhow::Ok(a.run(s, 1, &c).await.err().context("old writer advanced")?) },
            takeover
        )?;
        ensure!(
            error.kind() == ErrorKind::Fenced
                && error.diagnostic().and_then(|d| d.sqlstate()) == Some("RS001")
        );
        ensure!(
            b.release(&old, &c)
                .await
                .err()
                .context("released successor")?
                .kind()
                == ErrorKind::Fenced
        );
        ensure!(b.snapshot(&successor, read_budget()?, &c).await?.revision() == 1);
        assert_forward(db, s, &d, false).await?;
        b.release(&successor, &c).await?;
        Ok(())
    })
    .await
}
