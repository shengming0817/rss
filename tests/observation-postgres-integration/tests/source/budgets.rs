use super::*;
use anyhow::Context as _;
use rss_projection::{
    ErrorKind as ProjectionError, Event, PageBudget, Phase, Position, ReadPage, Source,
};

#[tokio::test]
async fn ordered_prefix_respects_all_three_budgets() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], check_budgets).await
}

async fn check_budgets(db: &pg::Database) -> anyhow::Result<()> {
    let store = Arc::new(store(db).await?);
    let inputs = seed_reports(&store).await?;
    // Exactly two large bodies fit only on the second source; the first
    // source must not skip over c to take the much smaller d.
    let bytes = Batch::MAX_ENCODED_BYTES;
    let source = source(store.clone(), pg::TENANT, bytes)?;
    let time = Budget::default();
    let c = time.control();
    let read = async |after, budget| {
        anyhow::Ok(events(
            source.read(source.scope(), after, budget, &c).await?,
        )?)
    };
    let prefix = read(None, page(4)?).await?;
    assert_eq!(
        prefix
            .iter()
            .map(|e| e.position().get())
            .collect::<Vec<_>>(),
        [1, 2]
    );
    check_reference_budget(&source, &prefix, &c).await?;
    let suffix = read(Some(prefix[1].position()), page(4)?).await?;
    assert_eq!(
        suffix
            .iter()
            .map(|e| e.position().get())
            .collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(read(Some(suffix[1].position()), page(4)?).await?.is_empty());
    check_body_threshold(store, &inputs, &c).await?;
    for (event, input) in prefix.iter().chain(&suffix).zip(&inputs) {
        let record = source.resolve(event, &c).await?;
        assert_eq!(record.record().batch(), input.batch());
    }
    check_evidence(db, &source, &prefix[0], prefix[1].position(), &c).await
}
async fn check_body_threshold(
    store: Arc<PgStore<TestClock>>,
    inputs: &[VerifiedBatch],
    c: &rss_projection::Control<'_, Budget>,
) -> anyhow::Result<()> {
    let exact_bytes = inputs[..3]
        .iter()
        .map(|b| b.batch().encode().len() as u32)
        .sum();
    let exact = source_support::source(store, pg::TENANT, exact_bytes)?;
    assert_eq!(
        events(exact.read(exact.scope(), None, page(4)?, c).await?)?.len(),
        3
    );
    Ok(())
}

async fn seed_reports(store: &PgStore<TestClock>) -> anyhow::Result<[VerifiedBatch; 4]> {
    let s = scope(pg::TENANT, "pages", "active")?;
    activate(store, &s, None).await?;
    let inputs = [
        large_report(&s, "a", 0)?,
        snapshot(&s, "b", 1)?,
        large_report(&s, "c", 2)?,
        snapshot(&s, "d", 3)?,
    ];
    for input in &inputs {
        store.receive(input, deadline()).await?;
    }
    Ok(inputs)
}

async fn check_reference_budget(
    source: &rss_observation_postgres::PgSource<TestClock>,
    prefix: &[Event],
    c: &rss_projection::Control<'_, Budget>,
) -> anyhow::Result<()> {
    let first = &prefix[0];
    let size = u32::try_from(first.payload().len())?;
    let blocked = source
        .read(source.scope(), None, PageBudget::new(4, size - 1)?, c)
        .await?;
    let ReadPage::Blocked {
        position,
        required_bytes,
    } = blocked
    else {
        anyhow::bail!("oversized reference admitted")
    };
    assert_eq!((position, required_bytes), (first.position(), size));
    assert_eq!(
        events(
            source
                .read(source.scope(), None, PageBudget::new(4, size)?, c)
                .await?
        )?,
        prefix[..1]
    );
    assert_eq!(
        events(source.read(source.scope(), None, page(1)?, c).await?)?,
        prefix[..1]
    );
    Ok(())
}

async fn check_evidence(
    db: &pg::Database,
    source: &rss_observation_postgres::PgSource<TestClock>,
    first: &Event,
    second: Position,
    c: &rss_projection::Control<'_, Budget>,
) -> anyhow::Result<()> {
    let misplaced = Event::new(
        source.scope().clone(),
        Position::new(2)?,
        first.id(),
        first.payload().to_vec(),
    )?;
    let error = source
        .resolve(&misplaced, c)
        .await
        .err()
        .context("operation unexpectedly succeeded")?;
    assert_eq!(error.kind(), ProjectionError::InvalidInput);
    assert_eq!(
        error.diagnostic().and_then(|d| d.position()),
        Some(misplaced.position())
    );
    let foreign = source_support::source(
        Arc::new(support::store(db).await?),
        pg::OTHER,
        Batch::MAX_ENCODED_BYTES,
    )?;
    assert_eq!(
        foreign
            .resolve(first, c)
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ProjectionError::ScopeMismatch
    );
    sqlx::query("UPDATE rss_observation.batches SET raw=decode('00','hex') WHERE log_position=2")
        .execute(&db.admin)
        .await?;
    let err = source
        .read(source.scope(), None, page(4)?, c)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("accepted corrupt report"))?;
    assert_eq!(err.kind(), ProjectionError::StorageContract);
    assert_eq!(
        err.diagnostic().map(|d| (d.phase(), d.position())),
        Some((Phase::Restore, Some(second)))
    );
    Ok(())
}
