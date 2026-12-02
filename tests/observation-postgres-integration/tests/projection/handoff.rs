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
async fn seed(db: &pg::Database) -> anyhow::Result<(PgStore<TestClock>, Scope)> {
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
        check_mid_page_change(db, rss_projection::ErrorKind::HistoryExpired, async {
            let outcome = maint
                .reclaim(
                    grant(&old, cutoff, 2)?,
                    ScanWindow::new(None, 1)?,
                    deadline(),
                )
                .await?;
            assert_eq!(outcome.reclaimed, 1);
            anyhow::Ok(())
        })
        .await?;
        Ok(maint.close(deadline()).await?)
    })
    .await
}

async fn check_mid_page_change(
    db: &pg::Database,
    kind: rss_projection::ErrorKind,
    change_row: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let report = run_mid_page(db, change_row).await?;
    let error = report
        .into_result()
        .err()
        .context("operation unexpectedly succeeded")?;
    assert_eq!(error.kind(), kind);
    assert_eq!(
        error.diagnostic().map(|d| (d.phase(), d.position())),
        Some((Phase::Restore, Some(Position::new(2)?)))
    );
    assert_unsettled(db).await
}

async fn prepare_facts(
    db: &pg::Database,
    bridge: &Bridge,
    c: &rss_projection::Control<'_, Budget>,
) -> anyhow::Result<()> {
    sqlx::query("ALTER TABLE public.business_changes ADD COLUMN received_at bigint NOT NULL")
        .execute(&db.admin)
        .await?;
    bridge.initialize(c).await
}
async fn run_mid_page(
    db: &pg::Database,
    change_row: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<rss_projection::Report> {
    let time = Budget::default();
    let c = time.control();
    let bridge = Bridge::open(db.writer.clone(), &c).await?;
    prepare_facts(db, &bridge, &c).await?;
    let mut gate = staged_gate(db).await?;
    let pid = barrier::pid(&mut gate).await?;
    let change = async {
        barrier::waiting(&db.admin, pid, None).await?;
        change_row.await?;
        gate.rollback().await?;
        anyhow::Ok(())
    };
    let session = bridge.session(&c).await?;
    let limit = rss_projection::RunLimit::new(page(2)?, 2)?;
    let (report, ()) = tokio::try_join!(
        async {
            anyhow::Ok(rss_projection::run_batched(&*bridge.source, &session, &c, limit).await)
        },
        change
    )?;
    Ok(report)
}
#[tokio::test]
async fn valid_receipt_change_reaches_the_second_effect() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        let store = store(db).await?;
        let stream = scope(pg::TENANT, "metadata", "one")?;
        activate(&store, &stream, None).await?;
        store
            .receive(&snapshot(&stream, "first", 0)?, deadline())
            .await?;
        let delta = report(
            &stream,
            "second",
            1,
            Body::Delta {
                baseline: Id::new("first")?,
                previous: 0,
                changes: vec![],
            },
        )?;
        let current = i64::try_from(
            store
                .receive(&delta, deadline())
                .await?
                .record()
                .received_at(),
        )? + 1;
        let report = run_mid_page(db, async {
            sqlx::query("UPDATE rss_observation.batches SET received_at=$1 WHERE log_position=2")
                .bind(current)
                .execute(&db.admin)
                .await?;
            Ok(())
        })
        .await?
        .into_result()?;
        assert_eq!(report.position, Some(Position::new(2)?));
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT received_at FROM public.business_changes WHERE id='second'"
            )
            .await?,
            current
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn changed_current_body_rolls_back_and_repair_allows_replay() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        seed(db).await?;
        let raw: Vec<u8> =
            sqlx::query_scalar("SELECT raw FROM rss_observation.batches WHERE log_position=2")
                .fetch_one(&db.admin)
                .await?;
        check_mid_page_change(db, rss_projection::ErrorKind::Rejected, async {
            sqlx::query(
                "UPDATE rss_observation.batches SET raw=decode('00','hex') WHERE log_position=2",
            )
            .execute(&db.admin)
            .await?;
            Ok(())
        })
        .await?;
        sqlx::query("UPDATE rss_observation.batches SET raw=$1 WHERE log_position=2")
            .bind(raw)
            .execute(&db.admin)
            .await?;
        assert_eq!(replay(db.writer.clone()).await?.applied, 2);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn borrowed_resolution_rejects_foreign_tenants_and_fixed_snapshots() -> anyhow::Result<()> {
    pg::prove(SCHEMAS, async |db| {
        seed(db).await?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(
                db.writer
                    .connect_options()
                    .as_ref()
                    .clone()
                    .options([("default_transaction_isolation", "serializable")]),
            )
            .await?;
        let timer = Budget::default();
        let control = timer.control();
        let bridge = Bridge::open(pool.clone(), &control).await?;
        let items = events(
            bridge
                .source
                .read(bridge.source.scope(), None, page(1)?, &control)
                .await?,
        )?;
        let item = items
            .into_iter()
            .next()
            .context("missing local observation")?;
        let foreign = rss_projection::SourceScope::new(
            rss_request_context::TenantId::parse(pg::OTHER)?,
            bridge.source.scope().source(),
        )?;
        let ordinary = rss_projection_postgres::PgStore::new(db.writer.clone(), &control).await?;
        let source = bridge.source.clone();
        let same_item = item.clone();
        let rejected = ordinary
            .local_tx(&foreign, &control, move |tx| {
                Box::pin(async move { Ok(source.resolve_in_transaction(tx, &same_item).await) })
            })
            .await?
            .err()
            .context("accepted a foreign tenant transaction")?;
        assert_eq!(rejected.kind(), rss_projection::ErrorKind::ScopeMismatch);
        assert_eq!(
            rejected.diagnostic().map(|d| d.phase()),
            Some(Phase::Admission)
        );
        let source = bridge.source.clone();
        let result = bridge
            .projection
            .local_tx(bridge.source.scope(), &control, move |tx| {
                Box::pin(async move { Ok(source.resolve_in_transaction(tx, &item).await) })
            })
            .await?;
        let err = result.err().context("accepted fixed snapshot")?;
        assert_eq!(err.kind(), rss_projection::ErrorKind::InvalidInput);
        assert_eq!(err.diagnostic().map(|d| d.phase()), Some(Phase::Admission));
        pool.close().await;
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
        prepare_facts(db, &bridge, &c).await?;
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
        let waiting = async {
            let mut stdin = child.stdin.take().context("missing worker stdin")?;
            stdin.write_all(&serde_json::to_vec(&input)?).await?;
            drop(stdin);
            tokio::select! {
                result = child.wait() => anyhow::bail!("worker exited before staging its first fact: {}", result?),
                result = barrier::waiting(&db.admin,pid,None) => result,
            }
        }.await;
        if child.try_wait()?.is_none() { child.start_kill()?; }
        let status=tokio::time::timeout(Duration::from_secs(5),child.wait()).await.context("reaping projection worker")??;
        let worker=waiting.with_context(|| format!("stage failed, reaped worker with {status}"))?;
        assert_eq!(status.signal(),Some(9));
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
