use super::*;
use anyhow::Context;
use bridge::*;
use rss_projection::{Phase, Position, Source};
use std::os::unix::process::ExitStatusExt;
use tokio::io::AsyncWriteExt;

async fn staged_gate(
    db: &pg::Database,
) -> anyhow::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut gate = db.admin.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(3466)")
        .execute(&mut *gate)
        .await?;
    Ok(gate)
}
async fn seed(db: &pg::Database) -> anyhow::Result<(PgStore<Clock>, Scope)> {
    let store = store(db).await?;
    let live = scope(pg::TENANT, "live", "one")?;
    let old = scope(pg::TENANT, "retired", "one")?;
    for (s, id) in [(&live, "first"), (&old, "second")] {
        activate(&store, s, None).await?;
        store.receive(&snapshot(s, id, 0)?, deadline()).await?;
    }
    Ok((store, old))
}
async fn assert_unsettled(db: &pg::Database) -> anyhow::Result<()> {
    assert_eq!(
        pg::count(&db.admin, "SELECT count(*) FROM public.business_changes").await?,
        0
    );
    assert_eq!(
        pg::count(&db.admin, "SELECT count(*) FROM rss_projection.receipts").await?,
        0
    );
    assert_eq!(
        pg::count(
            &db.admin,
            "SELECT count(*) FROM rss_projection.checkpoints WHERE position IS NULL"
        )
        .await?,
        1
    );
    Ok(())
}
#[tokio::test]
async fn release_between_callbacks_rolls_back_the_first_fact() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        let (store, old) = seed(db).await?;
        retire(&store, &old, 1).await?;
        let maint = maintenance(db).await?;
        let cutoff = eligible(db).await?;
        let time = Budget::default();
        let c = time.control();
        let bridge = Bridge::open(db.writer.clone(), &c).await?;
        bridge.initialize(&c).await?;
        let mut gate = staged_gate(db).await?;
        let pid = barrier::pid(&mut gate).await?;
        let expire = async {
            barrier::waiting(&db.admin, pid, None).await?;
            let outcome = maint
                .reclaim(
                    grant(&old, cutoff, 2)?,
                    ScanWindow::new(None, 1)?,
                    deadline(),
                )
                .await?;
            assert_eq!(outcome.reclaimed, 1);
            gate.rollback().await?;
            anyhow::Ok(())
        };
        let session = bridge.session(&c).await?;
        let limit = rss_projection::RunLimit::new(page(2)?, 2)?;
        let (report, ()) = tokio::try_join!(
            async {
                anyhow::Ok(rss_projection::run_batched(&*bridge.source, &session, &c, limit).await)
            },
            expire
        )?;
        let error = report.into_result().unwrap_err();
        assert_eq!(error.kind(), rss_projection::ErrorKind::HistoryExpired);
        assert_eq!(
            error.diagnostic().map(|d| (d.phase(), d.position())),
            Some((Phase::Restore, Some(Position::new(2)?)))
        );
        assert_unsettled(db).await?;
        maint.close(deadline()).await?;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn killed_worker_replays_exact_journal_identities() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        seed(db).await?;
        let time = Budget::default();
        let c = time.control();
        let bridge = Bridge::open(db.writer.clone(), &c).await?;
        bridge.initialize(&c).await?;
        let expected = events(
            bridge
                .source
                .read(bridge.source.scope(), None, page(2)?, &c)
                .await?,
        )?;
        let mut gate = staged_gate(db).await?;
        let pid = barrier::pid(&mut gate).await?;
        let mut child = tokio::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "handoff_worker::consume",
                "--ignored",
                "--nocapture",
            ])
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let input = testkit::example_process::pg_input(&db.tls, "proof_writer", pg::TENANT);
        let mut stdin = child.stdin.take().context("missing worker stdin")?;
        stdin.write_all(&serde_json::to_vec(&input)?).await?;
        drop(stdin);
        let worker = barrier::waiting(&db.admin, pid, None).await?;
        child.start_kill()?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await??
                .signal(),
            Some(9)
        );
        gate.rollback().await?;
        barrier::wait_retired(&db.admin, worker).await?;
        assert_unsettled(db).await?;
        let report = replay(db.writer.clone()).await?;
        assert_eq!(
            (report.applied, report.position),
            (2, Some(Position::new(2)?))
        );
        let facts: Vec<String> =
            sqlx::query_scalar("SELECT id FROM public.business_changes ORDER BY id")
                .fetch_all(&db.admin)
                .await?;
        assert_eq!(facts, ["first", "second"]);
        let mut expected: Vec<_> = expected
            .iter()
            .map(|e| {
                (
                    e.as_ref().id().to_owned(),
                    e.as_ref().fingerprint().to_vec(),
                )
            })
            .collect();
        expected.sort();
        let receipts: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT event_id,fingerprint FROM rss_projection.receipts ORDER BY event_id",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(receipts, expected);
        assert_eq!(replay(db.writer.clone()).await?.applied, 0);
        Ok(())
    })
    .await
}
