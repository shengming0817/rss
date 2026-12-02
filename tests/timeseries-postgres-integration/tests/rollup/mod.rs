use super::*;

#[tokio::test]
async fn mixed_replay_invalidates_only_changed_buckets_and_restarts_partial_fold()
-> anyhow::Result<()> {
    let f = postgres("pg-ts-rollup").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let control = sample(&d, "control", 11, 20)?;
    confirmed(
        f.write(&batch(
            "initial",
            vec![
                sample(&d, "a", 2, 2)?,
                sample(&d, "b", 3, 3)?,
                control.clone(),
                sample(&d, "end", 22, 2)?,
            ],
        )?)
        .await?,
    )?;
    let sp = spec(&d, 10)?;
    let recalc = |name| {
        plan(
            name,
            MaintenanceAction::Recompute {
                spec: sp.clone(),
                window: window(0, 30)?,
            },
            1,
        )
    };
    complete(&f.store, recalc("seed")?).await?;
    confirmed(
        f.write(&batch(
            "mixed",
            vec![
                control,
                sample(&d, "fresh", 4, 4)?,
                sample(&d, "other-fresh", 23, 3)?,
            ],
        )?)
        .await?,
    )?;
    assert_eq!(
        aggregate(&f.store, sp.clone(), 0, 10)
            .await?
            .refreshed_through,
        None
    );
    assert_eq!(
        aggregate(&f.store, sp.clone(), 10, 20)
            .await?
            .refreshed_through,
        Some(Timestamp::new(20)?)
    );
    assert_eq!(
        aggregate(&f.store, sp.clone(), 20, 30)
            .await?
            .refreshed_through,
        None
    );
    let work = recalc("again")?;
    let req = Authorized::<MaintenanceRequest>::verify(&authority(TENANT)?, work)?;
    let MaintenanceProgress::More { next, .. } =
        confirmed(f.store.step(&req, None, deadline()?).await?)?
    else {
        anyhow::bail!("expected a partial fold")
    };
    confirmed(
        f.write(&batch("late", vec![sample(&d, "earlier", 1, 11)?])?)
            .await?,
    )?;
    let reopened = f.reopen().await?;
    complete_after(&reopened, &req, Some(next)).await?;
    let page = aggregate(&reopened, sp, 0, 10).await?;
    assert_eq!(page.refreshed_through, Some(Timestamp::new(10)?));
    assert!(
        matches!(page.buckets[0].value,AggregateValue::Mean{sum:Sum::U128(20),count} if count.get()==4)
    );
    Ok(())
}
fn ordered_sample(
    d: &Definition,
    name: &str,
    at: i64,
    value: Value,
    start: Option<i64>,
) -> anyhow::Result<Sample> {
    let input = SampleInput {
        stream: Stream::new(d.spec().scope.clone(), id("sensor")?, id("generation")?),
        series: Series::new(
            d.clone(),
            id("device")?,
            id("resource")?,
            Default::default(),
        )?,
        id: id(name)?,
        sequence: at as u64,
        observed_at: Timestamp::new(at)?,
        interval: start.map(|v| window(v, at)).transpose()?,
        reading: Reading::Valid(value),
    };
    Ok(Sample::new(input)?)
}
async fn ordered_read(
    store: &PgStore<Timer>,
    spec: SummarySpec,
    range: Interval,
    op: AggregateOp,
) -> anyhow::Result<AggregatePage> {
    let q = AggregateQuery::new(
        spec,
        range,
        QueryBudget {
            max_series: NonZeroU32::MIN,
            max_points: NonZeroU32::new(100).ok_or(Error::InvalidInput)?,
        },
        op,
    )?;
    Ok(store
        .aggregate(
            &Authorized::<AggregateQuery>::verify(&authority(TENANT)?, q)?,
            None,
            deadline()?,
        )
        .await?)
}
fn ordered_spec(
    s: &Sample,
    coverage: CoveragePolicy,
    gap: Option<NonZeroU64>,
) -> anyhow::Result<SummarySpec> {
    Ok(SummarySpec::new(
        s.input().stream.clone(),
        s.input().series.clone(),
        NonZeroU64::new(10).ok_or(Error::InvalidInput)?,
        coverage,
        gap,
    )?)
}
#[tokio::test]
async fn observed_only_transition_invalidates_across_empty_buckets() -> anyhow::Result<()> {
    let f = postgres("ts-observed-only").await?;
    let mut ds = definition(TENANT)?.spec().clone();
    ds.metric = Metric::Bool;
    let d = Definition::new(ds)?;
    f.register(&d).await?;
    let a = ordered_sample(&d, "a", 0, Value::Bool(false), None)?;
    let sp = ordered_spec(&a, CoveragePolicy::ObservedOnly, None)?;
    f.write(&batch(
        "initial",
        vec![a, ordered_sample(&d, "b", 25, Value::Bool(true), None)?],
    )?)
    .await?;
    complete(
        &f.store,
        plan(
            "refresh",
            MaintenanceAction::Recompute {
                spec: sp.clone(),
                window: window(20, 30)?,
            },
            1,
        )?,
    )
    .await?;
    assert!(
        matches!(ordered_read(&f.store,sp.clone(),window(20,30)?,AggregateOp::Transitions).await?.buckets[0].value,AggregateValue::Transitions(ref v) if v.len()==1)
    );
    f.write(&batch(
        "late",
        vec![ordered_sample(&d, "late", 5, Value::Bool(true), None)?],
    )?)
    .await?;
    let page = ordered_read(
        &f.store,
        sp.clone(),
        window(20, 30)?,
        AggregateOp::Transitions,
    )
    .await?;
    assert_eq!(page.refreshed_through, None);
    assert!(matches!(page.buckets[0].value,AggregateValue::Transitions(ref v) if v.is_empty()));
    Ok(())
}
