use super::{fixture::*, scenarios::model};
use anyhow::Context;
use rss_observation::{
    Access, Authority, Body, Error, ErrorKind, Id, LifecycleGrant, LookupOutcome, MaintenanceGrant,
    ObservationMaintenance, ObservationStore, Policy, ReadGrant, RetirementGrant, ScanWindow,
    Scope,
};
use rss_observation_postgres::{Fault, PgMaintenance, PgStore};
use rss_projection::{Control, Execution, GenerationStart, ProjectionScope, ReplayBound, Source};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::time::Duration;

pub(super) const EXPIRY: i64 = 100 + 86400 + 3600;

pub(super) async fn maintenance_role(f: &Fixture) -> anyhow::Result<PgPool> {
    sqlx::raw_sql("CREATE ROLE obs_maint LOGIN PASSWORD 'fixture-only' NOSUPERUSER NOBYPASSRLS;
      GRANT USAGE ON SCHEMA rss_observation TO obs_maint;
      GRANT EXECUTE ON FUNCTION rss_observation.reclaim(text,bigint,bigint,numeric,integer) TO obs_maint")
        .execute(&f.admin).await?;
    Ok(PgPoolOptions::new()
        .max_connections(3)
        .connect_with(f.options.clone().username("obs_maint"))
        .await?)
}
fn grant(s: &Scope, cutoff: i64, through: i64) -> Result<MaintenanceGrant, Error> {
    MaintenanceGrant::verify(&Trusted, s.clone(), cutoff, through)
}
struct TenantMaintenance;
impl Authority for TenantMaintenance {
    fn authorize(&self, access: Access<'_>) -> Result<(), Error> {
        match access {
            Access::Maintain {
                scope,
                cutoff: EXPIRY,
                release_through: 1,
            } if scope.tenant().to_string() == TENANT => Ok(()),
            _ => Err(ErrorKind::Unauthorized.into()),
        }
    }
}
#[tokio::test]
async fn maintenance_permissions_and_tenant_isolation() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let maint_pool = maintenance_role(&f).await?;
    assert!(
        PgStore::new(maint_pool.clone(), Clock, deadline())
            .await
            .is_err()
    );
    assert!(
        PgMaintenance::new(f.pool.clone(), Clock, deadline())
            .await
            .is_err()
    );
    let s = scope(TENANT, "obj", "r", "src", "old")?;
    let other = scope(OTHER, "obj", "r", "src", "old")?;
    MaintenanceGrant::verify(&TenantMaintenance, s.clone(), EXPIRY, 1)?;
    for (s, t, p) in [(&other, EXPIRY, 1), (&s, EXPIRY + 1, 1), (&s, EXPIRY, 2)] {
        assert_eq!(
            MaintenanceGrant::verify(&TenantMaintenance, s.clone(), t, p)
                .err()
                .context("expected operation to fail")?
                .kind(),
            ErrorKind::Unauthorized
        );
    }
    // Validate membership configuration at pool admission, in both directions.
    sqlx::raw_sql(
        "CREATE ROLE obs_manager NOLOGIN;
        GRANT obs_manager TO handoff_runtime WITH SET TRUE, INHERIT FALSE;
        GRANT obs_maint TO obs_manager WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
    )
    .execute(&f.admin)
    .await?;
    assert!(
        PgStore::new(f.pool.clone(), Clock, deadline())
            .await
            .is_err()
    );
    sqlx::raw_sql(
        "REVOKE obs_manager FROM handoff_runtime;
        GRANT handoff_runtime TO obs_maint WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
    )
    .execute(&f.admin)
    .await?;
    assert!(
        PgMaintenance::new(maint_pool.clone(), Clock, deadline())
            .await
            .is_err()
    );
    sqlx::raw_sql("REVOKE handoff_runtime FROM obs_maint")
        .execute(&f.admin)
        .await?;
    let (permitted,raw_write):(bool,bool)=sqlx::query_as("SELECT has_function_privilege(current_user,'rss_observation.reclaim(text,bigint,bigint,numeric,integer)','EXECUTE'),has_table_privilege(current_user,'rss_observation.batches','UPDATE')").fetch_one(&f.pool).await?;
    assert_eq!((permitted, raw_write), (false, false));
    let mut tx = maint_pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(TENANT)
        .execute(&mut *tx)
        .await?;
    let rejected = sqlx::query("SELECT * FROM rss_observation.reclaim($1,100,0,NULL,1)")
        .bind(other.encode()?)
        .execute(&mut *tx)
        .await
        .err()
        .context("expected operation to fail")?;
    assert_eq!(
        rejected
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("OB007")
    );
    tx.rollback().await?;
    let store = f.store().await?;
    let maint = PgMaintenance::new(maint_pool, Clock, deadline()).await?;
    let w = ScanWindow::new(None, 4)?;
    assert_eq!(
        maint
            .reclaim(grant(&s, EXPIRY, 0)?, w, deadline())
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::UnknownStream
    );
    for stream in [&s, &other] {
        activate(&store, stream, None).await?;
        f.stage(&batch(stream, "same", 0, "all", Body::Snapshot(vec![]))?)
            .await?
            .0
            .commit()
            .await?;
    }
    assert_eq!(
        maint
            .reclaim(grant(&s, EXPIRY, 1)?, w, deadline())
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::LifecycleConflict
    );
    for tenant in [TENANT, OTHER] {
        activate(&store, &scope(tenant, "obj", "r2", "src", "new")?, Some(1)).await?;
    }
    maint.reclaim(grant(&s, EXPIRY, 1)?, w, deadline()).await?;
    assert!(matches!(
        store
            .lookup(
                &ReadGrant::verify(&Trusted, other.clone())?,
                &Id::new("same")?,
                deadline()
            )
            .await?,
        LookupOutcome::Found(_)
    ));
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let token = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(30), &token);
    assert_eq!(
        f.source(store, OTHER)?
            .bounds(&control)
            .await?
            .expired_through,
        None
    );
    Ok(())
}

#[tokio::test]
async fn retire_without_successor_serializes_with_last_report() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let store = f.store().await?;
    let maint_pool = maintenance_role(&f).await?;
    sqlx::query("GRANT EXECUTE ON FUNCTION rss_observation.retire(text,numeric) TO obs_maint")
        .execute(&f.owner)
        .await?;
    assert!(
        PgMaintenance::new(maint_pool.clone(), Clock, deadline())
            .await
            .is_err()
    );
    sqlx::query("REVOKE EXECUTE ON FUNCTION rss_observation.retire(text,numeric) FROM obs_maint")
        .execute(&f.owner)
        .await?;
    let maint = PgMaintenance::new(maint_pool, Clock, deadline()).await?;
    let restricted = PgPoolOptions::new()
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET default_transaction_isolation = 'repeatable read'")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(f.options.clone())
        .await?;
    let missing = PgStore::new_with_retirement(restricted.clone(), Clock, deadline()).await;
    assert_eq!(
        missing
            .err()
            .context("missing retirement permission admitted")?
            .kind(),
        ErrorKind::Unauthorized
    );
    let old = scope(TENANT, "device", "reg", "da", "epoch")?;
    let retire = || RetirementGrant::verify(&Trusted, old.clone(), 1);
    assert!(RetirementGrant::verify(&TenantMaintenance, old.clone(), 1).is_err());
    activate(&store, &old, None).await?;
    assert!(store.retire(&retire()?, deadline()).await.is_err());
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION rss_observation.retire(text,numeric) TO handoff_runtime",
    )
    .execute(&f.owner)
    .await?;
    let store =
        std::sync::Arc::new(PgStore::new_with_retirement(restricted, Clock, deadline()).await?);
    let wrong = RetirementGrant::verify(&Trusted, old.clone(), 2)?;
    assert_eq!(
        store
            .retire(&wrong, deadline())
            .await
            .err()
            .context("expected rejection")?
            .kind(),
        ErrorKind::LifecycleConflict
    );
    let first = batch(&old, "one", 1, "all", Body::Snapshot(vec![]))?;
    let (pending, blocker) = f.stage(&first).await?;
    // The final accepted report holds the stream lock until its complete receipt commits.
    let worker = store.clone();
    let target = retire()?;
    worker.inject_next_fault(Fault::CommitAckLost);
    let closing = tokio::spawn(async move { worker.retire(&target, deadline()).await });
    f.wait_for_blocked(blocker, 1).await?;
    let retiring_pid: i32 = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='handoff_runtime' AND $1=ANY(pg_blocking_pids(pid))")
        .bind(blocker).fetch_one(&f.admin).await?;
    // The retry first sees a missing receipt and queues behind retirement on the stream row.
    let (replayed, settled) = tokio::join!(store.receive(&first, deadline()), async {
        f.wait_for_blocked(retiring_pid, 1).await?;
        pending.commit().await?;
        Ok::<_, anyhow::Error>(())
    });
    settled?;
    assert!(
        matches!(replayed?, rss_observation::ReceiveOutcome::Replay(record) if record.received_at()==100)
    );
    assert_eq!(
        closing
            .await?
            .err()
            .context("expected uncertain commit")?
            .kind(),
        ErrorKind::CommitUnknown
    );
    store.retire(&retire()?, deadline()).await?;
    activate(&store, &old, None).await?; // historical activation replay
    assert!(matches!(
        store.receive(&first, deadline()).await?,
        rss_observation::ReceiveOutcome::Replay(_)
    ));
    let second = batch(&old, "two", 2, "all", Body::Snapshot(vec![]))?;
    assert_eq!(
        store
            .receive(&second, deadline())
            .await
            .err()
            .context("expected rejection")?
            .kind(),
        ErrorKind::StaleEpoch
    );
    let page = maint
        .reclaim(
            grant(&old, EXPIRY, 1)?,
            ScanWindow::new(None, 1)?,
            deadline(),
        )
        .await?;
    assert_eq!(page.reclaimed, 1);
    assert_eq!(
        store
            .receive(&first, deadline())
            .await
            .err()
            .context("expected rejection")?
            .kind(),
        ErrorKind::HistoryExpired
    );
    let next = scope(TENANT, "device", "reg", "da", "next")?;
    activate(&store, &next, Some(1)).await?;
    store.retire(&retire()?, deadline()).await?;
    store
        .receive(
            &batch(&next, "one", 1, "all", Body::Snapshot(vec![]))?,
            deadline(),
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn retired_receipts_and_interleaved_journal() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let store = f.store().await?;
    let pool = maintenance_role(&f).await?;
    let maint = PgMaintenance::new(pool.clone(), Clock, deadline()).await?;
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let token = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(60), &token);
    let a = scope(TENANT, "A", "r", "s", "active")?;
    let b = scope(TENANT, "B", "r", "s", "retired")?;
    for stream in [&a, &b] {
        activate(&store, stream, None).await?;
    }
    let active = batch(&a, "snap", 0, "all", Body::Snapshot(vec![]))?;
    store.receive(&active, deadline()).await?;
    let old = batch(&b, "snap", 0, "all", Body::Snapshot(vec![]))?;
    f.stage(&old).await?.0.commit().await?;
    let delta = batch(
        &a,
        "delta",
        1,
        "all",
        Body::Delta {
            baseline: Id::new("snap")?,
            previous: 0,
            changes: vec![],
        },
    )?;
    assert!(
        store
            .receive(&delta, deadline())
            .await?
            .record()
            .decision()
            .outcome()
            .is_applicable()
    );
    let partial = batch(&b, "partial", u64::MAX, "all", Body::Partial(vec![]))?;
    f.stage(&partial).await?.0.commit().await?;
    let b_read = ReadGrant::verify(&Trusted, b.clone())?;
    let source = f.source(store.clone(), TENANT)?;
    let all = expected_events(
        source
            .read(source.scope(), None, page_budget(4)?, &control)
            .await?,
    )?;
    let [first, second, third] = all.as_slice() else {
        anyhow::bail!("expected three journal positions")
    };
    let next = scope(TENANT, "B", "r", "s", "new")?;
    activate(&store, &next, Some(1)).await?;
    let w = ScanWindow::new(None, 2)?;
    assert_eq!(
        maint
            .reclaim(grant(&b, EXPIRY - 1, 2)?, w, deadline())
            .await?
            .reclaimed,
        0
    );
    for (cutoff, through) in [(i64::MAX, 2), (EXPIRY, 4)] {
        assert_eq!(
            maint
                .reclaim(grant(&b, cutoff, through)?, w, deadline())
                .await
                .err()
                .context("expected operation to fail")?
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    let g = || grant(&b, EXPIRY, 1);
    let protected = maint.reclaim(g()?, w, deadline()).await?;
    assert_eq!(
        (
            protected.scanned,
            protected.reclaimed,
            protected.last_examined
        ),
        (2, 1, Some(u64::MAX))
    );
    assert_eq!(source.bounds(&control).await?.expired_through, None);
    assert!(matches!(
        store.lookup(&b_read, old.batch().id(), deadline()).await?,
        LookupOutcome::Found(_)
    ));
    let projection = f.projection(&control).await?;
    let generation = ProjectionScope::new(source.scope().clone(), "facts", "fixed")?;
    projection
        .initialize(
            &generation,
            &model::DEFINITION,
            GenerationStart::beginning(),
            ReplayBound::Through(Some(third.as_ref().position())),
            &control,
        )
        .await?;
    let execution = projection.projection(
        projection
            .takeover(&generation, &model::DEFINITION, &control)
            .await?,
        model::Facts::new(source.clone()),
    )?;
    execution.execute(None, first, &control).await?;
    let original: String =
        sqlx::query_scalar("SELECT policy FROM rss_observation.streams WHERE scope=$1")
            .bind(b.encode()?)
            .fetch_one(&f.admin)
            .await?;
    for damaged in [
        original.replace("\"version\":1", "\"version\":2"),
        original.replace("\"retrySeconds\":86400", "\"retrySeconds\":-1"),
        original.replace(":86400", ":864e2"),
        original.replace("\"version\":1", "\"version\":1e0"),
    ] {
        assert!(Policy::decode(&damaged).is_err());
        sqlx::query("UPDATE rss_observation.streams SET policy=$1 WHERE scope=$2")
            .bind(&damaged)
            .bind(b.encode()?)
            .execute(&f.admin)
            .await?;
        sqlx::query(
            "UPDATE rss_observation.batches SET policy=$1 WHERE scope=$2 AND raw IS NOT NULL",
        )
        .bind(&damaged)
        .bind(b.encode()?)
        .execute(&f.admin)
        .await?;
        assert_eq!(
            maint
                .reclaim(grant(&b, EXPIRY, 2)?, w, deadline())
                .await
                .err()
                .context("corrupt policy admitted")?
                .kind(),
            ErrorKind::Invariant
        );
        let intact: bool = sqlx::query_scalar(
            "SELECT raw IS NOT NULL FROM rss_observation.batches WHERE scope=$1 AND batch_id=$2",
        )
        .bind(b.encode()?)
        .bind(old.batch().id().as_str())
        .fetch_one(&f.admin)
        .await?;
        assert!(intact);
        assert_eq!(source.bounds(&control).await?.expired_through, None);
    }
    sqlx::query("UPDATE rss_observation.streams SET policy=$1 WHERE scope=$2")
        .bind(&original)
        .bind(b.encode()?)
        .execute(&f.admin)
        .await?;
    sqlx::query("UPDATE rss_observation.batches SET policy=$1 WHERE scope=$2 AND raw IS NOT NULL")
        .bind(original)
        .bind(b.encode()?)
        .execute(&f.admin)
        .await?;
    let release = || grant(&b, EXPIRY, 2);
    maint.inject_next_fault(Fault::BeforeCommit);
    assert_eq!(
        maint
            .reclaim(release()?, w, deadline())
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::Storage
    );
    assert_same_record(
        source.resolve(second.as_ref(), &control).await?.record(),
        store.receive(&old, deadline()).await?.record(),
    );
    // Hold a real cleanup after both writes, before settlement. Other connections must
    // still observe the original receipt and the complete page in the old MVCC snapshot.
    let mut staged = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(TENANT)
        .execute(&mut *staged)
        .await?;
    let staged_count: i32 =
        sqlx::query_scalar("SELECT reclaimed FROM rss_observation.reclaim($1,$2,2,NULL,2)")
            .bind(b.encode()?)
            .bind(EXPIRY)
            .fetch_one(&mut *staged)
            .await?;
    assert_eq!(staged_count, 1);
    let read_limit = page_budget(4)?;
    let (replay, resolved, page) = tokio::join!(
        store.receive(&old, deadline()),
        source.resolve(second.as_ref(), &control),
        source.read(
            source.scope(),
            Some(first.as_ref().position()),
            read_limit,
            &control
        )
    );
    assert_same_record(replay?.record(), resolved?.record());
    assert_eq!(
        expected_events(page?)?
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>(),
        [second.as_ref(), third.as_ref()]
    );
    staged.rollback().await?;
    maint.inject_next_fault(Fault::CommitAckLost);
    assert_eq!(
        maint
            .reclaim(release()?, w, deadline())
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::CommitUnknown
    );
    let (scope_json,id,identity):(String,String,Vec<u8>)=sqlx::query_as(
        "SELECT scope,batch_id,fingerprint FROM rss_observation.batches WHERE scope=$1 AND log_position=2 AND raw IS NULL")
        .bind(b.encode()?).fetch_one(&f.admin).await?;
    let scope = serde_json::from_str(&scope_json)?;
    let batch_id = Id::new(id)?;
    let identity = identity
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid retained fingerprint"))?;
    let reference = |position| {
        rss_observation_postgres::reference_event(
            source.scope(),
            position,
            &scope,
            &batch_id,
            identity,
        )
    };
    assert_eq!(
        reference(rss_projection::Position::new(0)?)
            .err()
            .context("zero journal position admitted")?
            .kind(),
        ErrorKind::InvalidInput
    );
    let archived = reference(second.as_ref().position())?;
    assert_eq!(&archived, second.as_ref());
    let repeat = maint.reclaim(release()?, w, deadline()).await?;
    assert_eq!(
        (repeat.scanned, repeat.reclaimed, repeat.released_bytes),
        (2, 0, 0)
    );
    assert!(
        maint
            .reclaim(
                release()?,
                ScanWindow::new(repeat.last_examined, 2)?,
                deadline()
            )
            .await?
            .finished
    );
    assert_eq!(
        source.bounds(&control).await?.expired_through,
        Some(second.as_ref().position())
    );
    assert_eq!(
        source.high_water(source.scope(), &control).await?,
        Some(third.as_ref().position())
    );
    for after in [None, Some(first.as_ref().position())] {
        assert_eq!(
            source
                .read(source.scope(), after, page_budget(4)?, &control)
                .await
                .err()
                .context("expected operation to fail")?
                .kind(),
            rss_projection::ErrorKind::HistoryExpired
        );
    }
    assert_eq!(
        expected_events(
            source
                .read(
                    source.scope(),
                    Some(second.as_ref().position()),
                    page_budget(4)?,
                    &control
                )
                .await?
        )?
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>(),
        [third.as_ref()]
    );
    assert_same_record(
        source.resolve(first.as_ref(), &control).await?.record(),
        store.receive(&active, deadline()).await?.record(),
    );
    assert_eq!(
        source
            .resolve(second.as_ref(), &control)
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        rss_projection::ErrorKind::HistoryExpired
    );
    let forged = rss_projection::Event::new(
        source.scope().clone(),
        second.as_ref().position(),
        first.as_ref().id(),
        first.as_ref().payload().to_vec(),
    )?;
    assert_eq!(
        source
            .resolve(&forged, &control)
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        rss_projection::ErrorKind::InvalidInput
    );
    assert_eq!(
        execution
            .execute(Some(first.as_ref().position()), second, &control)
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        rss_projection::ErrorKind::HistoryExpired
    );
    assert_eq!(
        execution.checkpoint(&control).await?.position,
        Some(first.as_ref().position())
    );
    let run = rss_projection::run_batched(
        &*source,
        &execution,
        &control,
        rss_projection::RunLimit::new(page_budget(4)?, 4)?,
    )
    .await;
    assert_eq!(
        run.into_result()
            .err()
            .context("expected operation to fail")?
            .kind(),
        rss_projection::ErrorKind::HistoryExpired
    );
    assert!(matches!(
        store.lookup(&b_read, old.batch().id(), deadline()).await?,
        LookupOutcome::Expired
    ));
    assert!(matches!(
        store
            .lookup(&b_read, &Id::new("missing")?, deadline())
            .await?,
        LookupOutcome::NotFound
    ));
    assert_eq!(
        store
            .receive(&old, deadline())
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::HistoryExpired
    );
    let changed = batch(&b, "snap", 0, "all", Body::Partial(vec![]))?;
    assert_eq!(
        store
            .receive(&changed, deadline())
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::Conflict
    );
    assert_eq!(
        store
            .receive(
                &batch(&b, "new", 3, "all", Body::Partial(vec![]))?,
                deadline()
            )
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::StaleEpoch
    );
    assert_eq!(
        store
            .activate(
                &LifecycleGrant::verify(&Trusted, b)?,
                Some(2),
                &Policy::new(86400, 3600, 3600)?,
                deadline()
            )
            .await
            .err()
            .context("expected operation to fail")?
            .kind(),
        ErrorKind::LifecycleConflict
    );
    // The host supplied the complete empty read model and both processed receipts.
    let restored = ProjectionScope::new(source.scope().clone(), "facts", "baseline")?;
    let start = GenerationStart::after(
        second.as_ref().position(),
        vec![
            rss_projection::BaselineReceipt::from_event(first.as_ref()),
            rss_projection::BaselineReceipt::from_event(second.as_ref()),
        ],
    )?;
    projection
        .initialize(
            &restored,
            &model::DEFINITION,
            start,
            ReplayBound::Through(Some(third.as_ref().position())),
            &control,
        )
        .await?;
    let rebuilt = projection.projection(
        projection
            .takeover(&restored, &model::DEFINITION, &control)
            .await?,
        model::Facts::new(source.clone()),
    )?;
    let limits = rss_projection::RunLimit::new(page_budget(3)?, 3)?;
    let done = rss_projection::run(&*source, &rebuilt, &control, limits)
        .await
        .into_result()?;
    assert_eq!(
        (done.position, done.applied),
        (Some(third.as_ref().position()), 1)
    );
    assert_eq!(
        rss_projection::run(&*source, &rebuilt, &control, limits)
            .await
            .into_result()?
            .applied,
        0
    );
    let next_delta = batch(
        &a,
        "next",
        2,
        "all",
        Body::Delta {
            baseline: Id::new("snap")?,
            previous: 1,
            changes: vec![],
        },
    )?;
    assert!(
        store
            .receive(&next_delta, deadline())
            .await?
            .record()
            .decision()
            .outcome()
            .is_applicable()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settlement_and_competing_pages() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let store = f.store().await?;
    let maint = PgMaintenance::new(maintenance_role(&f).await?, Clock, deadline()).await?;
    let old = scope(TENANT, "obj", "r", "s", "old")?;
    let next = scope(TENANT, "obj", "r", "s", "new")?;
    activate(&store, &old, None).await?;
    let report = batch(&old, "snapshot", 0, "all", Body::Snapshot(vec![]))?;
    // Stage both the batch and a lifecycle switch on the same connection. The
    // object UPDATE lock makes the retry wait *after* it has observed Missing.
    let (mut pending, pid) = f.stage(&report).await?;
    sqlx::query("SELECT rss_observation.activate($1,1,$2,$3)")
        .bind(next.encode()?)
        .bind(Policy::new(86400, 3600, 3600)?.encode()?)
        .bind(rss_observation::State::initial().encode()?)
        .execute(&mut *pending)
        .await?;
    let retry_store = store.clone();
    let retry = batch(&old, "snapshot", 0, "all", Body::Snapshot(vec![]))?;
    let retry_task = tokio::spawn(async move { retry_store.receive(&retry, deadline()).await });
    f.wait_for_blocked(pid, 1).await?;
    pending.commit().await?;
    assert!(matches!(
        retry_task.await??,
        rss_observation::ReceiveOutcome::Replay(_)
    ));
    let authorized = || grant(&old, EXPIRY, 1);
    let window = ScanWindow::new(None, 1)?;
    let read = ReadGrant::verify(&Trusted, old.clone())?;
    for fault in [Fault::CommitPending, Fault::RollbackAckLost] {
        let expected = match fault {
            Fault::CommitPending => ErrorKind::CommitUnknown,
            _ => ErrorKind::RollbackFailed,
        };
        maint.inject_next_fault(fault);
        let budget = rss_request_context::Deadline::at(
            rss_observation::Clock::now(&Clock) + Duration::from_millis(400),
        );
        assert_eq!(
            maint
                .reclaim(authorized()?, window, budget)
                .await
                .err()
                .context("expected interruption")?
                .kind(),
            expected
        );
        assert!(matches!(
            store.lookup(&read, report.batch().id(), deadline()).await?,
            LookupOutcome::Found(_)
        ));
    }
    let (one, two) = tokio::try_join!(
        maint.reclaim(authorized()?, window, deadline()),
        maint.reclaim(authorized()?, window, deadline())
    )?;
    assert_eq!(one.reclaimed + two.reclaimed, 1);
    assert_eq!(
        one.released_bytes + two.released_bytes,
        report.batch().encode().len() as u64
    );
    assert_eq!((one.last_examined, two.last_examined), (Some(0), Some(0)));
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let token = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(30), &token);
    let source = f.source(store, TENANT)?;
    let bounds = source.bounds(&control).await?;
    assert_eq!(bounds.high_water, bounds.expired_through);
    assert_eq!(bounds.high_water.map(|p| p.get()), Some(1));
    assert!(
        expected_events(
            source
                .read(source.scope(), bounds.high_water, page_budget(1)?, &control)
                .await?
        )?
        .is_empty()
    );
    Ok(())
}
