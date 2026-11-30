use super::fixture::*;
use rss_observation::{Body, ObservationStore};
use rss_projection::Source;
#[tokio::test]
async fn catalog_admission_is_independent_of_schema_visibility() -> anyhow::Result<()> {
    use rss_observation_postgres::{PgMaintenance, PgStore};
    let f = Fixture::new().await?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(f.options.clone())
        .await?;
    sqlx::raw_sql("SET search_path=rss_observation,public; SET quote_all_identifiers=on")
        .execute(&pool)
        .await?;
    let session = || {
        sqlx::query_as::<_, (i32, String, String)>(
            "SELECT pg_backend_pid(),current_setting('search_path'),current_setting('quote_all_identifiers')",
        )
    };
    let original = session().fetch_one(&pool).await?;
    for grant in [
        "REVOKE USAGE ON SCHEMA rss_observation FROM handoff_runtime",
        "GRANT USAGE ON SCHEMA rss_observation TO handoff_runtime",
    ] {
        sqlx::query(grant).execute(&f.owner).await?;
        PgStore::new(pool.clone(), Clock, deadline()).await?;
        PgMaintenance::new(pool.clone(), Clock, deadline()).await?;
        assert_eq!(session().fetch_one(&pool).await?, original);
    }
    Ok(())
}

#[tokio::test]
async fn missing_select_is_reported_by_the_read() -> anyhow::Result<()> {
    use rss_observation::{ErrorKind, ReadGrant};

    let f = Fixture::new().await?;
    let scope = scope(TENANT, "device", "registration", "source", "epoch")?;
    let grant = ReadGrant::verify(&Trusted, scope.clone())?;
    sqlx::query("REVOKE SELECT ON rss_observation.streams FROM handoff_runtime")
        .execute(&f.owner)
        .await?;
    let store = f.store().await?;
    assert_eq!(
        store
            .state(&grant, deadline())
            .await
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Unauthorized)
    );
    sqlx::query("GRANT SELECT ON rss_observation.streams TO handoff_runtime")
        .execute(&f.owner)
        .await?;
    activate(&store, &scope, None).await?;
    store.state(&grant, deadline()).await?;
    Ok(())
}

#[tokio::test]
async fn permanent_resolver_failures_reject_the_effect() -> anyhow::Result<()> {
    use rss_projection::{Control, GenerationStart, ProjectionScope, ReplayBound};
    let f = Fixture::new().await?;
    let (source, event) = resolver_record(&f).await?;
    let clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = Control::new(&clock, std::time::Duration::from_secs(30), &cancel);
    let projection = f.projection(&control).await?;
    let scope = ProjectionScope::new(source.scope().clone(), "facts", "reject")?;
    projection
        .initialize(
            &scope,
            &super::scenarios::model::DEFINITION,
            GenerationStart::beginning(),
            ReplayBound::Live,
            &control,
        )
        .await?;
    let execution = projection.projection(
        projection
            .takeover(&scope, &super::scenarios::model::DEFINITION, &control)
            .await?,
        super::scenarios::model::Facts::new(source.clone()),
    )?;
    reject_permanent(&f, &source, &execution, &control, &event).await
}
async fn resolver_record(
    f: &Fixture,
) -> anyhow::Result<(
    std::sync::Arc<rss_observation_postgres::PgSource<Clock, rss_observation_postgres::LocalPages>>,
    rss_projection::EventWith<rss_observation_postgres::VerifiedObservation>,
)> {
    let budget_clock = ProjectionClock(rss_observation::Clock::now(&Clock));
    let budget_cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(
        &budget_clock,
        std::time::Duration::from_secs(60),
        &budget_cancel,
    );
    let store = f.store().await?;
    let scope = scope(TENANT, "resolver", "r", "source", "e")?;
    activate(&store, &scope, None).await?;
    store
        .receive(
            &batch(&scope, "snapshot", 0, "all", Body::Snapshot(vec![]))?,
            deadline(),
        )
        .await?;
    let source = f.source(store, TENANT)?;
    let events = expected_events(
        source
            .read(source.scope(), None, page_budget(1)?, &control)
            .await?,
    )?;
    Ok((source, events[0].clone()))
}
async fn reject_permanent(
    f: &Fixture,
    source: &rss_observation_postgres::PgSource<Clock, rss_observation_postgres::LocalPages>,
    execution: &impl rss_projection::Execution<
        Item = rss_projection::EventWith<rss_observation_postgres::VerifiedObservation>,
    >,
    control: &rss_projection::Control<'_, ProjectionClock>,
    event: &rss_projection::EventWith<rss_observation_postgres::VerifiedObservation>,
) -> anyhow::Result<()> {
    let invalid = rss_projection::Event::new(
        event.as_ref().source().clone(),
        event.as_ref().position(),
        event.as_ref().id(),
        br#"{"version":2}"#.to_vec(),
    )?;
    assert_eq!(
        source
            .resolve(&invalid, control)
            .await
            .err()
            .map(|e| e.kind()),
        Some(rss_projection::ErrorKind::InvalidInput)
    );
    sqlx::raw_sql("REVOKE SELECT ON rss_observation.batches FROM handoff_runtime")
        .execute(&f.owner)
        .await?;
    let independent = source.resolve(event.as_ref(), control).await;
    let atomic = execution.execute(None, event, control).await;
    sqlx::raw_sql("GRANT SELECT ON rss_observation.batches TO handoff_runtime")
        .execute(&f.owner)
        .await?;
    assert_eq!(
        independent.err().map(|e| e.kind()),
        Some(rss_projection::ErrorKind::StorageContract)
    );
    assert_eq!(
        atomic.err().map(|e| e.kind()),
        Some(rss_projection::ErrorKind::Rejected)
    );
    assert_eq!(execution.checkpoint(control).await?.position, None);
    Ok(())
}
