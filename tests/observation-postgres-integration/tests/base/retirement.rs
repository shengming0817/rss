use super::*;
use anyhow::Context as _;
use rss_observation_postgres::PgMaintenance;
#[tokio::test]
async fn retirement_waits_for_last_receive_and_fences_the_epoch() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], async |db| {
        let store = store(db).await?;
        let s = scope(pg::TENANT, "retirement", "old")?;
        activate(&store, &s, None).await?;
        store
            .receive(&snapshot(&s, "initial", 0)?, deadline())
            .await?;
        let last = snapshot(&s, "last", 1)?;
        let mut gate = db.admin.begin().await?;
        sqlx::query("SELECT 1 FROM rss_observation.journals FOR UPDATE")
            .execute(&mut *gate)
            .await?;
        let pid = barrier::pid(&mut gate).await?;
        let queued = async {
            let writer = barrier::waiting(&db.admin, pid, None).await?;
            let release = async {
                barrier::waiting(&db.admin, writer, None).await?;
                gate.rollback().await?;
                anyhow::Ok(())
            };
            tokio::try_join!(async { anyhow::Ok(retire(&store, &s, 1).await?) }, release)?;
            anyhow::Ok(())
        };
        tokio::try_join!(
            async { anyhow::Ok(store.receive(&last, deadline()).await?) },
            queued
        )?;
        assert_eq!(
            retire(&store, &s, 2)
                .await
                .err()
                .context("operation unexpectedly succeeded")?
                .kind(),
            ErrorKind::LifecycleConflict
        );
        assert_eq!(activate(&store, &s, None).await?, 1);
        assert_eq!(
            store
                .receive(&snapshot(&s, "late", 2)?, deadline())
                .await
                .err()
                .context("operation unexpectedly succeeded")?
                .kind(),
            ErrorKind::StaleEpoch
        );
        assert!(matches!(
            store.receive(&last, deadline()).await?,
            ReceiveOutcome::Replay(_)
        ));
        let next = scope(pg::TENANT, "retirement", "new")?;
        assert_eq!(activate(&store, &next, Some(1)).await?, 2);
        retire(&store, &s, 1).await?;
        store
            .receive(&snapshot(&next, "new", 0)?, deadline())
            .await?;
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT last_position FROM rss_observation.journals"
            )
            .await?,
            3
        );
        Ok(())
    })
    .await
}
#[tokio::test]
async fn maintenance_counts_candidates_and_resumes_after_an_interrupted_page() -> anyhow::Result<()>
{
    pg::prove(&[SCHEMA], reclaim_windows).await
}

async fn reclaim_windows(db: &pg::Database) -> anyhow::Result<()> {
    let store = store(db).await?;
    let s = scope(pg::TENANT, "windows", "old")?;
    let (input, received) = seed_target(db, &store, &s).await?;
    let controls = seed_controls(&store).await?;
    let maintenance = maintenance(db).await?;
    let window = ScanWindow::new(None, 64)?;
    let cutoff = eligible(db).await?;
    verify_active(&maintenance, &s, cutoff, window).await?;
    retire(&store, &s, 1).await?;
    verify_grants(db, &s, cutoff, window).await?;
    let w = protected_windows(&maintenance, &s, cutoff, received).await?;
    interrupt_release(db, &store, &maintenance, &input, cutoff, w).await?;
    release_once(db, &maintenance, &input, cutoff, w).await?;
    verify_controls(db, &store, &controls).await?;
    verify_expired(&store, &input).await?;
    Ok(maintenance.close(deadline()).await?)
}
async fn verify_active(
    maintenance: &PgMaintenance<TestClock>,
    s: &Scope,
    cutoff: i64,
    window: ScanWindow,
) -> anyhow::Result<()> {
    assert_eq!(
        maintenance
            .reclaim(grant(s, cutoff, 1)?, window, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::LifecycleConflict
    );
    Ok(())
}
async fn verify_grants(
    db: &pg::Database,
    s: &Scope,
    cutoff: i64,
    window: ScanWindow,
) -> anyhow::Result<()> {
    let denied = PgMaintenance::new(db.writer.clone(), TestClock, deadline()).await?;
    assert_eq!(
        denied
            .reclaim(grant(s, cutoff, 1)?, window, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::Unauthorized
    );
    let reader = db.reader().await?;
    let foreign = scope(pg::OTHER, "windows", "old")?;
    for (target, limit, state) in [(s, 0, "OB005"), (s, 1025, "OB005"), (&foreign, 1, "OB007")] {
        let mut tx = pg::begin(&reader, pg::TENANT).await?;
        let err = sqlx::query("SELECT * FROM rss_observation.reclaim($1,$2,1,NULL,$3)")
            .bind(target.encode()?)
            .bind(cutoff)
            .bind(limit)
            .execute(&mut *tx)
            .await
            .err()
            .context("operation unexpectedly succeeded")?;
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some(state)
        );
        tx.rollback().await?;
    }
    reader.close().await;
    Ok(())
}
async fn protected_windows(
    maintenance: &PgMaintenance<TestClock>,
    s: &Scope,
    cutoff: i64,
    received: u64,
) -> anyhow::Result<ScanWindow> {
    let mut after = None;
    for (limit, last) in [(64, 63), (65, 128)] {
        let page = maintenance
            .reclaim(
                grant(s, cutoff, 1)?,
                ScanWindow::new(after, limit)?,
                deadline(),
            )
            .await?;
        assert_eq!(
            (
                page.scanned,
                page.reclaimed,
                page.last_examined,
                page.finished
            ),
            (u32::from(limit), 0, Some(last), false)
        );
        after = page.last_examined;
    }
    let w = ScanWindow::new(after, 1024)?;
    for (age, through) in [(i64::try_from(received)? + 1, 1), (cutoff, 0)] {
        let page = maintenance
            .reclaim(grant(s, age, through)?, w, deadline())
            .await?;
        assert_eq!(
            (page.scanned, page.reclaimed, page.released_bytes),
            (1024, 0, 0)
        );
    }
    Ok(w)
}
async fn interrupt_release(
    db: &pg::Database,
    store: &PgStore<TestClock>,
    maintenance: &PgMaintenance<TestClock>,
    input: &VerifiedBatch,
    cutoff: i64,
    w: ScanWindow,
) -> anyhow::Result<()> {
    let s = input.scope();
    let mut lock = db.admin.begin().await?;
    sqlx::query("SELECT 1 FROM rss_observation.journals FOR UPDATE")
        .execute(&mut *lock)
        .await?;
    let pid = barrier::pid(&mut lock).await?;
    let cancel = async {
        let worker = barrier::waiting(&db.admin, pid, None).await?;
        assert!(matches!(
            store
                .lookup(&read(s)?, input.batch().id(), deadline())
                .await?,
            LookupOutcome::Found(_)
        ));
        anyhow::ensure!(
            sqlx::query_scalar::<_, bool>("SELECT pg_cancel_backend($1)")
                .bind(worker)
                .fetch_one(&db.admin)
                .await?
        );
        anyhow::Ok(())
    };
    let auth = grant(s, cutoff, 1)?;
    let (out, ()) = tokio::try_join!(
        async { anyhow::Ok(maintenance.reclaim(auth, w, deadline()).await) },
        cancel
    )?;
    assert_eq!(
        out.err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::Deadline
    );
    lock.rollback().await?;
    assert_eq!(
        pg::count(
            &db.admin,
            "SELECT expired_through FROM rss_observation.journals WHERE tenant_id='f47ac10b-58cc-4372-a567-0e02b2c3d479'"
        )
        .await?,
        0
    );
    Ok(())
}
async fn release_once(
    db: &pg::Database,
    maintenance: &PgMaintenance<TestClock>,
    input: &VerifiedBatch,
    cutoff: i64,
    w: ScanWindow,
) -> anyhow::Result<()> {
    let s = input.scope();
    let competitor = PgMaintenance::new(db.reader().await?, TestClock, deadline()).await?;
    let mut lock = db.admin.begin().await?;
    sqlx::query("SELECT 1 FROM rss_observation.journals WHERE tenant_id=$1::uuid FOR UPDATE")
        .bind(pg::TENANT)
        .execute(&mut *lock)
        .await?;
    let pid = barrier::pid(&mut lock).await?;
    let first_grant = grant(s, cutoff, 1)?;
    let race = async {
        let first = barrier::waiting(&db.admin, pid, None).await?;
        let unlock = async {
            barrier::waiting(&db.admin, first, None).await?;
            lock.rollback().await?;
            anyhow::Ok(())
        };
        let second_grant = grant(s, cutoff, 1)?;
        let (page, ()) = tokio::try_join!(
            async { anyhow::Ok(competitor.reclaim(second_grant, w, deadline()).await?) },
            unlock
        )?;
        anyhow::Ok(page)
    };
    let (page, other) = tokio::try_join!(
        async { anyhow::Ok(maintenance.reclaim(first_grant, w, deadline()).await?) },
        race
    )?;
    for result in [&page, &other] {
        assert_eq!(
            (result.scanned, result.last_examined, result.finished),
            (1024, Some(1152), false)
        );
    }
    assert_eq!(page.reclaimed + other.reclaimed, 1);
    assert_eq!(
        page.released_bytes + other.released_bytes,
        input.batch().encode().len() as u64
    );
    competitor.close(deadline()).await?;
    let tail = maintenance
        .reclaim(
            grant(s, cutoff, 1)?,
            ScanWindow::new(page.last_examined, 1)?,
            deadline(),
        )
        .await?;
    assert_eq!((tail.scanned, tail.finished), (0, true));
    Ok(())
}
async fn verify_expired(store: &PgStore<TestClock>, input: &VerifiedBatch) -> anyhow::Result<()> {
    let s = input.scope();
    assert!(
        matches!(store.lookup(&read(s)?,input.batch().id(),deadline()).await?,LookupOutcome::Expired(fp) if fp==input.fingerprint())
    );
    assert_eq!(
        store
            .receive(input, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::HistoryExpired
    );
    let changed = report(s, "retained", 1152, Body::Partial(vec![]))?;
    assert_eq!(
        store
            .receive(&changed, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::Conflict
    );
    Ok(())
}

async fn seed_released_prefix(db: &pg::Database, s: &Scope) -> anyhow::Result<()> {
    // Already released identity headers still consume window slots.
    sqlx::query("INSERT INTO rss_observation.batches(tenant_id,scope,batch_id,sequence,fingerprint,received_at,applicable)
          SELECT $1::uuid,$2,n::text,n,sha256(convert_to(n::text,'utf8')),1,false FROM generate_series(0,1151) n")
            .bind(pg::TENANT).bind(s.encode()?).execute(&db.admin).await?;
    Ok(())
}

async fn seed_controls(store: &PgStore<TestClock>) -> anyhow::Result<Vec<VerifiedBatch>> {
    let mut controls = Vec::new();
    for tenant in [pg::TENANT, pg::OTHER] {
        let stream = scope(tenant, "untouched", "old")?;
        activate(store, &stream, None).await?;
        let batch = snapshot(&stream, "retained", 1152)?;
        store.receive(&batch, deadline()).await?;
        controls.push(batch);
    }
    Ok(controls)
}
async fn verify_controls(
    db: &pg::Database,
    store: &PgStore<TestClock>,
    controls: &[VerifiedBatch],
) -> anyhow::Result<()> {
    for batch in controls {
        let LookupOutcome::Found(receipt) = store
            .lookup(&read(batch.scope())?, batch.batch().id(), deadline())
            .await?
        else {
            anyhow::bail!("neighbor receipt was reclaimed")
        };
        assert_eq!(receipt.fingerprint, batch.fingerprint());
    }
    for (tenant, floor) in [(pg::TENANT, 1_i64), (pg::OTHER, 0)] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT expired_through FROM rss_observation.journals WHERE tenant_id=$1::uuid"
            )
            .bind(tenant)
            .fetch_one(&db.admin)
            .await?,
            floor
        );
    }
    Ok(())
}

async fn seed_target(
    db: &pg::Database,
    store: &PgStore<TestClock>,
    s: &Scope,
) -> anyhow::Result<(VerifiedBatch, u64)> {
    activate(store, s, None).await?;
    let input = snapshot(s, "retained", 1152)?;
    let received = store
        .receive(&input, deadline())
        .await?
        .record()
        .received_at();
    seed_released_prefix(db, s).await?;
    Ok((input, received))
}
