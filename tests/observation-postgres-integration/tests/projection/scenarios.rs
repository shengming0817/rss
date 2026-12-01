use super::fixture::*;
mod batch_cost;
mod read_cost;
mod recheck;
mod settlement;
use rss_observation::{
    Body, Change, Id, LookupOutcome, ObservationStore, ReadGrant, ReceiveOutcome,
};
use rss_projection::{
    Control, Event, Execution, GenerationStart, Position, ProjectionScope, ReplayBound, RunLimit,
    Source,
};
use rss_projection_postgres::PgFault;
use std::time::Duration;
#[path = "../../../../crates/examples/src/observation/model.rs"]
pub(super) mod model;
fn up(key: &str, n: u8) -> anyhow::Result<Change> {
    Ok(Change::upsert(Id::new(key)?, vec![n]))
}
async fn values(
    f: &Fixture,
    tenant: &str,
    generation: &str,
    coverage: &str,
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    Ok(sqlx::query_as("SELECT fact_key,value FROM public.observation_facts WHERE tenant_id=$1::uuid AND generation=$2 AND coverage=$3 ORDER BY fact_key")
        .bind(tenant).bind(generation).bind(coverage).fetch_all(&f.admin).await?)
}
type ObsStore = rss_observation_postgres::PgStore<Clock>;
type ObsSource = rss_observation_postgres::PgSource<Clock, rss_observation_postgres::LocalPages>;
type Session = rss_projection_postgres::PgProjection<model::Facts<Clock>>;
use std::sync::Arc;
struct Inputs {
    store: Arc<ObsStore>,
    source: Arc<ObsSource>,
    stream: rss_observation::Scope,
    first: rss_observation::VerifiedBatch,
    saved: ReceiveOutcome,
}
async fn seed(f: &Fixture) -> anyhow::Result<Inputs> {
    let store = f.store().await?;
    let source = f.source(store.clone(), TENANT)?;
    let stream = scope(TENANT, "composition", "r1", "agent", "e1")?;
    activate(&store, &stream, None).await?;
    let first = first_snapshot(&stream)?;
    let saved = store.receive(&first, deadline()).await?;
    seed_delta(&store, &stream).await?;
    Ok(Inputs {
        store,
        source,
        stream,
        first,
        saved,
    })
}
fn first_snapshot(
    stream: &rss_observation::Scope,
) -> anyhow::Result<rss_observation::VerifiedBatch> {
    let first = batch(
        stream,
        "snapshot",
        0,
        "inside",
        Body::Snapshot(vec![up("a", 1)?, up("b", 2)?, up("c", 3)?]),
    )?;
    Ok(first)
}
async fn seed_delta(store: &ObsStore, stream: &rss_observation::Scope) -> anyhow::Result<()> {
    store
        .receive(
            &batch(
                stream,
                "delta",
                1,
                "inside",
                Body::Delta {
                    baseline: Id::new("snapshot")?,
                    previous: 0,
                    changes: vec![up("a", 3)?, Change::delete(Id::new("c")?)],
                },
            )?,
            deadline(),
        )
        .await?;
    Ok(())
}
async fn session(
    projection: &rss_projection_postgres::PgStore,
    scope: &ProjectionScope,
    source: &Arc<ObsSource>,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<Session> {
    projection
        .initialize(
            scope,
            &model::DEFINITION,
            GenerationStart::beginning(),
            ReplayBound::Live,
            control,
        )
        .await?;
    let execution = projection.projection(
        projection
            .takeover(scope, &model::DEFINITION, control)
            .await?,
        model::Facts::new(source.clone()),
    )?;
    Ok(execution)
}
pub async fn composition(f: &Fixture) -> anyhow::Result<()> {
    let input = seed(f).await?;
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(60), &cancel);
    let scope = input.source.scope();
    let reference = f.reference_source(
        input.store.clone(),
        TENANT,
        rss_observation::Batch::MAX_ENCODED_BYTES,
    )?;
    reference_budget(&reference, scope, &control).await?;
    reference_budget(input.source.as_ref(), scope, &control).await?;
    let projection = f.projection(&control).await?;
    let scope = ProjectionScope::new(input.source.scope().clone(), "facts", "live")?;
    let execution = session(&projection, &scope, &input.source, &control).await?;
    definition_and_source(f, &input, &projection, &scope, &execution, &control).await?;
    initial_projection(f, &input.source, &execution, &control).await?;
    reject_incomplete(&input).await?;
    queue_recovery(&input).await?;
    let execution = session(&projection, &scope, &input.source, &control).await?;
    recovered_projection(f, &input.source, &execution, &control).await?;
    queue_empty(&input).await?;
    fail_and_commit(f, &input.source, &execution, &projection, &clock, &cancel).await?;
    resumed_projection(f, &input, &execution, &scope, &control).await?;
    Ok(())
}
async fn reference_budget(
    source: &impl Source,
    scope: &rss_projection::SourceScope,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    use rss_projection::{PageBudget, ReadPage};
    let events = expected_events(source.read(scope, None, page_budget(2)?, control).await?)?;
    assert_eq!(events.len(), 2);
    let first = events[0].as_ref();
    let bytes = u32::try_from(first.payload().len())?;
    assert!(matches!(
        source.read(scope, None, PageBudget::new(2, bytes - 1)?, control).await?,
        ReadPage::Blocked {position, required_bytes} if position == first.position() && required_bytes == bytes
    ));
    let prefix = expected_events(
        source
            .read(scope, None, PageBudget::new(2, bytes)?, control)
            .await?,
    )?;
    assert_eq!(prefix.len(), 1);
    assert_eq!(prefix[0].as_ref(), first);
    Ok(())
}
async fn initial_projection(
    f: &Fixture,
    source: &Arc<ObsSource>,
    execution: &Session,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    assert_eq!(execution.checkpoint(control).await?.position, None);
    assert!(values(f, TENANT, "live", "inside").await?.is_empty());
    let report = rss_projection::run(
        source.as_ref(),
        execution,
        control,
        RunLimit::new(page_budget(2)?, 50)?,
    )
    .await
    .into_result()?;
    assert_eq!(report.applied, 2);
    assert_eq!(
        values(f, TENANT, "live", "inside").await?,
        vec![("a".into(), vec![3]), ("b".into(), vec![2])]
    );
    Ok(())
}
async fn reject_incomplete(input: &Inputs) -> anyhow::Result<()> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let Inputs {
        store,
        source,
        stream,
        ..
    } = input;
    let cursor = source.high_water(source.scope(), &control).await?;
    store
        .receive(
            &batch(
                stream,
                "gap",
                3,
                "inside",
                Body::Delta {
                    baseline: Id::new("snapshot")?,
                    previous: 2,
                    changes: vec![Change::delete(Id::new("b")?)],
                },
            )?,
            deadline(),
        )
        .await?;
    store
        .receive(
            &batch(stream, "partial", 4, "inside", Body::Partial(vec![]))?,
            deadline(),
        )
        .await?;
    store
        .receive(
            &batch(
                stream,
                "failure",
                5,
                "inside",
                Body::Failed {
                    code: Id::new("offline")?,
                },
            )?,
            deadline(),
        )
        .await?;
    assert_eq!(source.high_water(source.scope(), &control).await?, cursor);
    assert!(
        expected_events(
            source
                .read(source.scope(), cursor, page_budget(10)?, &control)
                .await?
        )?
        .is_empty()
    );
    Ok(())
}
async fn queue_recovery(input: &Inputs) -> anyhow::Result<()> {
    let Inputs { store, stream, .. } = input;
    store
        .receive(
            &batch(
                stream,
                "outside",
                6,
                "outside",
                Body::Snapshot(vec![up("z", 9)?]),
            )?,
            deadline(),
        )
        .await?;
    store
        .receive(
            &batch(
                stream,
                "recovery",
                7,
                "inside",
                Body::Snapshot(vec![up("a", 4)?]),
            )?,
            deadline(),
        )
        .await?;
    Ok(())
}
async fn recovered_projection(
    f: &Fixture,
    source: &Arc<ObsSource>,
    execution: &Session,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    let recovered = rss_projection::run(
        source.as_ref(),
        execution,
        control,
        RunLimit::new(page_budget(2)?, 50)?,
    )
    .await
    .into_result()?;
    assert_eq!(recovered.applied, 2);
    assert_eq!(
        values(f, TENANT, "live", "inside").await?,
        vec![("a".into(), vec![4])]
    );
    assert_eq!(
        values(f, TENANT, "live", "outside").await?,
        vec![("z".into(), vec![9])]
    );
    Ok(())
}
async fn queue_empty(input: &Inputs) -> anyhow::Result<()> {
    let Inputs { store, stream, .. } = input;
    store
        .receive(
            &batch(stream, "empty", 8, "inside", Body::Snapshot(vec![]))?,
            deadline(),
        )
        .await?;
    Ok(())
}
async fn fail_and_commit(
    f: &Fixture,
    source: &Arc<ObsSource>,
    execution: &Session,
    projection: &rss_projection_postgres::PgStore,
    clock: &ProjectionClock,
    cancel: &tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    let control = Control::new(clock, Duration::from_secs(30), cancel);
    let checkpoint = execution.checkpoint(&control).await?.position;
    let next = expected_events(
        source
            .read(source.scope(), checkpoint, page_budget(1)?, &control)
            .await?,
    )?;
    projection.inject_next_fault(PgFault::CommitPending);
    let short = Control::new(
        clock,
        rss_projection::Timer::now(clock) + Duration::from_millis(100),
        cancel,
    );
    assert!(
        execution
            .execute(checkpoint, &next[0], &short)
            .await
            .is_err()
    );
    assert_eq!(execution.checkpoint(&control).await?.position, checkpoint);
    assert_eq!(values(f, TENANT, "live", "inside").await?.len(), 1);
    projection.inject_next_fault(PgFault::CommitUnknownAfterAck);
    assert!(
        execution
            .execute(checkpoint, &next[0], &control)
            .await
            .is_err()
    );
    assert!(values(f, TENANT, "live", "inside").await?.is_empty());
    Ok(())
}
async fn resumed_projection(
    f: &Fixture,
    input: &Inputs,
    execution: &Session,
    scope: &ProjectionScope,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    let Inputs {
        store,
        source,
        first,
        saved,
        ..
    } = input;
    let restart = f.projection(control).await?;
    let resumed = restart.projection(
        restart.takeover(scope, &model::DEFINITION, control).await?,
        model::Facts::new(source.clone()),
    )?;
    let report = rss_projection::run(
        source.as_ref(),
        &resumed,
        control,
        RunLimit::new(page_budget(10)?, 50)?,
    )
    .await
    .into_result()?;
    assert_eq!(report.applied, 0);
    assert!(execution.checkpoint(control).await.is_err());
    let retry = store.receive(first, deadline()).await?;
    assert!(matches!(retry, ReceiveOutcome::Replay(_)));
    assert_eq!(retry.record().received_at(), saved.record().received_at());
    assert_eq!(values(f, TENANT, "live", "outside").await?.len(), 1);
    Ok(())
}
pub async fn ordered_visibility(f: &Fixture) -> anyhow::Result<()> {
    let store = f.store().await?;
    let source = f.source(store.clone(), TENANT)?;
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(60), &cancel);
    let projection = f.projection(&control).await?;
    let scope = ProjectionScope::new(source.scope().clone(), "facts", "ordered")?;
    let execution = session(&projection, &scope, &source, &control).await?;
    for rollback in [false, true] {
        concurrent_pair(f, &store, &source, &execution, &control, rollback).await?;
    }
    Ok(())
}
async fn parallel_inputs(
    store: &ObsStore,
    rollback: bool,
) -> anyhow::Result<(
    rss_observation::VerifiedBatch,
    rss_observation::VerifiedBatch,
)> {
    let name = if rollback { "rollback" } else { "commit" };
    let a = scope(TENANT, &format!("first-{name}"), "r", "agent", "e")?;
    let b = scope(TENANT, &format!("second-{name}"), "r", "agent", "e")?;
    activate(store, &a, None).await?;
    activate(store, &b, None).await?;
    let input = batch(&a, "first", 0, "all", Body::Snapshot(vec![]))?;
    let other = batch(&b, "second", 0, "all", Body::Snapshot(vec![]))?;
    Ok((input, other))
}
async fn concurrent_pair(
    f: &Fixture,
    store: &ObsStore,
    source: &ObsSource,
    execution: &Session,
    control: &Control<'_, ProjectionClock>,
    rollback: bool,
) -> anyhow::Result<()> {
    let (input, other) = parallel_inputs(store, rollback).await?;
    let before = source.high_water(source.scope(), control).await?;
    let (tx, pid) = f.stage(&input).await?;
    let (pending, settled) = tokio::join!(store.receive(&other, deadline()), async {
        f.wait_for_blocked(pid, 1).await?;
        assert_eq!(source.high_water(source.scope(), control).await?, before);
        assert!(
            expected_events(
                source
                    .read(source.scope(), before, page_budget(10)?, control)
                    .await?
            )?
            .is_empty()
        );
        project_to(source, execution, before, control).await?;
        if rollback {
            tx.rollback().await?;
        } else {
            tx.commit().await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    settled?;
    pending?;
    let first = store
        .lookup(
            &ReadGrant::verify(&Trusted, input.scope().clone())?,
            input.batch().id(),
            deadline(),
        )
        .await?;
    assert!(matches!(
        (first, rollback),
        (LookupOutcome::NotFound, true) | (LookupOutcome::Found(_), false)
    ));
    let events = expected_events(
        source
            .read(source.scope(), before, page_budget(10)?, control)
            .await?,
    )?;
    assert_eq!(events.len(), if rollback { 1 } else { 2 });
    assert_positions(&events, before);
    project_to(
        source,
        execution,
        events.last().map(|e| e.as_ref().position()),
        control,
    )
    .await
}

async fn project_to(
    source: &ObsSource,
    execution: &Session,
    expected: Option<Position>,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    let report = rss_projection::run(
        source,
        execution,
        control,
        RunLimit::new(page_budget(10)?, 50)?,
    )
    .await
    .into_result()?;
    assert_eq!(report.position, expected);
    assert_eq!(execution.checkpoint(control).await?.position, expected);
    Ok(())
}
fn assert_positions(
    events: &[rss_projection::EventWith<rss_observation_postgres::VerifiedObservation>],
    before: Option<Position>,
) {
    let start = before.map_or(0, |p| p.get());
    for (offset, event) in events.iter().enumerate() {
        assert_eq!(event.as_ref().position().get(), start + 1 + offset as u64);
    }
}
struct Large {
    store: Arc<ObsStore>,
    source: Arc<ObsSource>,
    stream: rss_observation::Scope,
    input: rss_observation::VerifiedBatch,
    receipt: ReceiveOutcome,
    event: Event,
}
pub async fn references_and_isolation(f: &Fixture) -> anyhow::Result<()> {
    let large = seed_large(f).await?;
    validate_large(&large).await?;
    reject_changed(f, &large).await?;
    lifecycle_records(&large).await?;
    ack_loss(&large.store).await?;
    isolated_effects(f, &large.source).await?;
    Ok(())
}
async fn seed_large(f: &Fixture) -> anyhow::Result<Large> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let store = f.store().await?;
    let source = f.source(store.clone(), OTHER)?;
    let stream = scope(OTHER, "large", "注册一", "采集器", "epoch")?;
    activate(&store, &stream, None).await?;
    let changes = (0..15)
        .map(|n| Ok(Change::upsert(Id::new(format!("{n}"))?, vec![255; 65536])))
        .collect::<Result<Vec<_>, rss_observation::Error>>()?;
    let input = batch(&stream, &"批".repeat(80), 0, "all", Body::Snapshot(changes))?;
    assert!(input.batch().encode().len() > 3_000_000);
    let receipt = store.receive(&input, deadline()).await?;
    let events = expected_events(
        source
            .read(source.scope(), None, page_budget(1000)?, &control)
            .await?,
    )?;
    assert_eq!(events.len(), 1);
    let event = events[0].as_ref().clone();
    Ok(Large {
        store,
        source,
        stream,
        input,
        receipt,
        event,
    })
}
async fn validate_large(large: &Large) -> anyhow::Result<()> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let Large {
        source,
        receipt,
        event,
        ..
    } = large;
    assert!(event.payload().len() < 4096);
    assert_eq!(event.id().len(), 64);
    let resolved = source.resolve(event, &control).await?;
    assert_eq!(resolved.record().batch(), receipt.record().batch());
    assert_eq!(
        expected_events(
            source
                .read(source.scope(), None, page_budget(1)?, &control)
                .await?
        )?[0]
            .as_ref(),
        event
    );
    Ok(())
}
async fn reject_changed(f: &Fixture, large: &Large) -> anyhow::Result<()> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let Large {
        store,
        source,
        event,
        ..
    } = large;
    let wrong = f.source(store.clone(), TENANT)?;
    assert!(
        source
            .read(wrong.scope(), None, page_budget(1)?, &control)
            .await
            .is_err()
    );
    assert!(wrong.resolve(event, &control).await.is_err());
    for payload in [
        b"{}".to_vec(),
        event.payload().iter().copied().chain([b' ']).collect(),
    ] {
        let changed = Event::new(
            event.source().clone(),
            event.position(),
            event.id(),
            payload,
        )?;
        assert!(source.resolve(&changed, &control).await.is_err());
    }
    let changed = Event::new(
        event.source().clone(),
        Position::new(event.position().get() + 1)?,
        event.id(),
        event.payload().to_vec(),
    )?;
    assert!(source.resolve(&changed, &control).await.is_err());
    Ok(())
}
async fn lifecycle_records(large: &Large) -> anyhow::Result<()> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let Large {
        store,
        source,
        stream,
        input,
        receipt,
        event,
    } = large;
    // Same batch identity across source/registration/epoch never aliases a prior fact.
    for (registration, producer, epoch, revision) in [
        ("注册一", "another", "epoch", 1),
        ("注册一", "another", "new-epoch", 2),
        ("注册二", "another", "epoch", 3),
    ] {
        let next = scope(OTHER, "large", registration, producer, epoch)?;
        activate(store, &next, Some(revision)).await?;
        let accepted = store
            .receive(
                &batch(
                    &next,
                    input.batch().id().as_str(),
                    0,
                    "all",
                    Body::Snapshot(vec![up("0", 4)?]),
                )?,
                deadline(),
            )
            .await?;
        let LookupOutcome::Found(current) = store
            .lookup(
                &ReadGrant::verify(&Trusted, next)?,
                input.batch().id(),
                deadline(),
            )
            .await?
        else {
            anyhow::bail!("missing current receipt")
        };
        assert_same_record(&current, accepted.record());
    }
    let all = expected_events(
        source
            .read(source.scope(), None, page_budget(10)?, &control)
            .await?,
    )?;
    let ids = all
        .iter()
        .map(|e| e.as_ref().id())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 4);
    assert_same_record(
        source.resolve(event, &control).await?.record(),
        receipt.record(),
    );
    let LookupOutcome::Found(retired) = store
        .lookup(
            &ReadGrant::verify(&Trusted, stream.clone())?,
            input.batch().id(),
            deadline(),
        )
        .await?
    else {
        anyhow::bail!("missing retired receipt")
    };
    assert_same_record(&retired, receipt.record());
    Ok(())
}
async fn ack_loss(store: &ObsStore) -> anyhow::Result<()> {
    store.inject_next_fault(rss_observation_postgres::Fault::CommitAckLost);
    let stream = scope(OTHER, "ack", "r", "agent", "e")?;
    activate(store, &stream, None).await?;
    store.inject_next_fault(rss_observation_postgres::Fault::CommitAckLost);
    let input = batch(&stream, "ack", 0, "all", Body::Snapshot(vec![]))?;
    assert!(matches!(
        store.receive(&input, deadline()).await?,
        ReceiveOutcome::Replay(_)
    ));
    Ok(())
}
async fn isolated_effects(f: &Fixture, source: &Arc<ObsSource>) -> anyhow::Result<()> {
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(30), &cancel);
    let projection = f.projection(&control).await?;
    let scope = ProjectionScope::new(source.scope().clone(), "facts", "isolation")?;
    projection
        .initialize(
            &scope,
            &model::DEFINITION,
            GenerationStart::beginning(),
            ReplayBound::Live,
            &control,
        )
        .await?;
    let execution = projection.projection(
        projection
            .takeover(&scope, &model::DEFINITION, &control)
            .await?,
        model::Facts::new(source.clone()),
    )?;
    let report = rss_projection::run(
        source.as_ref(),
        &execution,
        &control,
        RunLimit::new(page_budget(10)?, 20)?,
    )
    .await
    .into_result()?;
    assert_eq!(report.applied, 5);
    let counts:(i64,i64)=sqlx::query_as("SELECT count(*),count(DISTINCT scope) FROM public.observation_facts WHERE tenant_id=$1::uuid AND generation='isolation'").bind(OTHER).fetch_one(&f.admin).await?;
    assert_eq!(counts, (18, 4));
    assert_eq!(values(f, TENANT, "live", "outside").await?.len(), 1);
    Ok(())
}

async fn definition_and_source(
    f: &Fixture,
    input: &Inputs,
    projection: &rss_projection_postgres::PgStore,
    scope: &ProjectionScope,
    execution: &Session,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    let before: String = sqlx::query_scalar("SELECT row_to_json(c)::text FROM rss_projection.checkpoints c WHERE tenant_id=$1::uuid AND generation='live'").bind(TENANT).fetch_one(&f.admin).await?;
    let changed = rss_projection::DefinitionIdentity::new([2; 32]);
    assert!(
        matches!(projection.takeover(scope, &changed, control).await, Err(e) if e.kind() == rss_projection::ErrorKind::Conflict)
    );
    let after: String = sqlx::query_scalar("SELECT row_to_json(c)::text FROM rss_projection.checkpoints c WHERE tenant_id=$1::uuid AND generation='live'").bind(TENANT).fetch_one(&f.admin).await?;
    assert_eq!(before, after);
    assert_eq!(execution.checkpoint(control).await?.position, None);
    assert!(values(f, TENANT, "live", "inside").await?.is_empty());
    rebuilt_checkpoint(input, projection, scope, control).await
}

async fn rebuilt_source(input: &Inputs) -> anyhow::Result<ObsSource> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let tenant = rss_request_context::TenantId::parse(TENANT)?;
    let max = rss_observation::Batch::MAX_ENCODED_BYTES;
    for (scope_tenant, budget, expected) in [
        (OTHER, max, rss_observation::ErrorKind::Unauthorized),
        (TENANT, max - 1, rss_observation::ErrorKind::InvalidInput),
    ] {
        let scope = rss_projection::SourceScope::new(
            rss_request_context::TenantId::parse(scope_tenant)?,
            "rebuilt",
        )?;
        let grant = rss_observation::JournalReadGrant::verify(&Trusted, tenant)?;
        let result =
            rss_observation_postgres::PgSource::new(input.store.clone(), grant, scope, budget);
        assert_eq!(result.err().map(|e| e.kind()), Some(expected));
    }
    let rebuilt = rss_observation_postgres::PgSource::new(
        input.store.clone(),
        rss_observation::JournalReadGrant::verify(&Trusted, tenant)?,
        rss_projection::SourceScope::new(tenant, "rebuilt")?,
        32 * 1024 * 1024,
    )?;
    let original = expected_events(
        input
            .source
            .read(input.source.scope(), None, page_budget(1)?, &control)
            .await?,
    )?;
    let new = expected_events(
        rebuilt
            .read(rebuilt.scope(), None, page_budget(1)?, &control)
            .await?,
    )?;
    assert_eq!(original.len(), 1);
    assert_eq!(new.len(), 1);
    assert_eq!(original[0].as_ref().payload(), new[0].as_ref().payload());
    assert_ne!(original[0].as_ref().source(), new[0].as_ref().source());
    assert!(
        matches!(rebuilt.resolve(original[0].as_ref(), &control).await, Err(e) if e.kind() == rss_projection::ErrorKind::ScopeMismatch)
    );
    Ok(rebuilt.into_local())
}

async fn rebuilt_checkpoint(
    input: &Inputs,
    projection: &rss_projection_postgres::PgStore,
    scope: &ProjectionScope,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    let rebuilt = rebuilt_source(input).await?;
    let new_scope = ProjectionScope::new(
        rebuilt.scope().clone(),
        scope.projection(),
        scope.generation(),
    )?;
    projection
        .initialize(
            &new_scope,
            &model::DEFINITION,
            GenerationStart::beginning(),
            ReplayBound::Live,
            control,
        )
        .await?;
    let checkpoint = projection.external_checkpoint(
        projection
            .takeover(&new_scope, &model::DEFINITION, control)
            .await?,
    )?;
    assert_eq!(
        rss_projection::ExternalCheckpoint::load(&checkpoint, control)
            .await?
            .position,
        None
    );
    Ok(())
}

pub async fn restore_diagnostics(f: &Fixture) -> anyhow::Result<()> {
    let input = seed(f).await?;
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(30), &cancel);

    let events = expected_events(
        input
            .source
            .read(input.source.scope(), None, page_budget(2)?, &control)
            .await?,
    )?;
    assert_eq!(events.len(), 2);
    let bad = &events[1];
    let projection = f.projection(&control).await?;
    let scope = ProjectionScope::new(input.source.scope().clone(), "facts", "bad-row")?;
    let execution = session(&projection, &scope, &input.source, &control).await?;
    let changed = sqlx::query(
        "UPDATE rss_observation.batches SET raw=$1 WHERE tenant_id=$2::uuid AND log_position=$3",
    )
    .bind(b"secret-payload".as_slice())
    .bind(TENANT)
    .bind(bad.as_ref().position().get() as i64)
    .execute(&f.admin)
    .await?;
    assert_eq!(changed.rows_affected(), 1);
    let reference = f.reference_source(
        input.store.clone(),
        TENANT,
        rss_observation::Batch::MAX_ENCODED_BYTES,
    )?;
    assert_prefix_before_corrupt_body(
        &reference,
        input.source.scope(),
        events[0].as_ref(),
        bad.as_ref(),
        &control,
    )
    .await?;
    assert_prefix_before_corrupt_body(
        input.source.as_ref(),
        input.source.scope(),
        events[0].as_ref(),
        bad.as_ref(),
        &control,
    )
    .await?;
    assert_source_failures(f, &input, &execution, bad, &control).await?;
    settlement::verify(f, &input, &execution, &projection, &events).await
}
async fn assert_prefix_before_corrupt_body(
    source: &impl Source,
    scope: &rss_projection::SourceScope,
    first: &Event,
    damaged: &Event,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    use rss_projection::{PageBudget, ReadPage};
    let budget = PageBudget::new(2, first.payload().len() as u32)?;
    let prefix = expected_events(source.read(scope, None, budget, control).await?)?;
    assert_eq!(prefix.len(), 1);
    assert_eq!(prefix[0].as_ref(), first);
    let cursor = Some(first.position());
    let bytes = damaged.payload().len() as u32;
    assert!(
        matches!(source.read(scope, cursor, PageBudget::new(2, bytes - 1)?, control).await?,
        ReadPage::Blocked { position, required_bytes } if position == damaged.position() && required_bytes == bytes)
    );
    let error = source
        .read(scope, cursor, PageBudget::new(2, bytes)?, control)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("admitted damaged report"))?;
    assert_restore_error(
        &error,
        rss_projection::ErrorKind::StorageContract,
        damaged.position(),
    )
}

async fn assert_source_failures(
    f: &Fixture,
    input: &Inputs,
    execution: &Session,
    bad: &rss_projection::EventWith<rss_observation_postgres::VerifiedObservation>,
    control: &Control<'_, ProjectionClock>,
) -> anyhow::Result<()> {
    use rss_projection::ErrorKind as Kind;
    let error = rss_projection::run(
        input.source.as_ref(),
        execution,
        control,
        RunLimit::new(page_budget(2)?, 2)?,
    )
    .await
    .into_result()
    .err()
    .ok_or_else(|| anyhow::anyhow!("bad source row accepted"))?;
    assert_restore_error(&error, Kind::StorageContract, bad.as_ref().position())?;
    assert_eq!(execution.checkpoint(control).await?.position, None);
    assert!(values(f, TENANT, "bad-row", "inside").await?.is_empty());
    let error = input
        .source
        .resolve(bad.as_ref(), control)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("bad row resolved"))?;
    assert_restore_error(&error, Kind::StorageContract, bad.as_ref().position())?;
    let error = execution
        .execute(None, bad, control)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("bad row applied"))?;
    assert_restore_error(&error, Kind::Rejected, bad.as_ref().position())?;
    assert_eq!(execution.checkpoint(control).await?.position, None);
    assert!(values(f, TENANT, "bad-row", "inside").await?.is_empty());

    Ok(())
}
fn assert_restore_error(
    error: &rss_projection::Error,
    kind: rss_projection::ErrorKind,
    position: Position,
) -> anyhow::Result<()> {
    assert_eq!(error.kind(), kind);
    let diagnostic = error
        .diagnostic()
        .ok_or_else(|| anyhow::anyhow!("missing restore diagnostic"))?;
    assert_eq!(diagnostic.phase(), rss_projection::Phase::Restore);
    assert_eq!(diagnostic.position(), Some(position));
    let mut chain: Option<&dyn std::error::Error> = Some(error);
    while let Some(value) = chain {
        let rendered = format!("{value:?} {value}");
        for secret in ["secret-payload", TENANT, "composition", "snapshot", "delta"] {
            assert!(!rendered.contains(secret), "unsafe diagnostic");
        }
        chain = value.source();
    }
    Ok(())
}
