use super::*;
#[tokio::test]
async fn predecessor_revisions_remain_fixed_across_cached_and_raw_pages() -> anyhow::Result<()> {
    prove("ch-prior", async |f| {
        let mut definition = definition(TENANT)?.spec().clone();
        definition.metric = Metric::Counter {
            number: NumberKind::U64,
            temporality: Temporality::Cumulative,
        };
        let d = Definition::new(definition)?;
        f.register(&d).await?;
        let point = |name: &str, time: i64, value: u64| -> anyhow::Result<Sample> {
            let input = SampleInput {
                stream: Stream::new(d.spec().scope.clone(), id("sensor")?, id("generation")?),
                series: Series::new(
                    d.clone(),
                    id("device")?,
                    id("resource")?,
                    Default::default(),
                )?,
                id: id(name)?,
                sequence: time as u64,
                observed_at: Timestamp::new(time)?,
                interval: Some(window(0, time)?),
                reading: Reading::Valid(Value::Number(Number::U64(value))),
            };
            Ok(Sample::new(input)?)
        };
        let b = batch(
            "seed",
            vec![
                point("prior", 90, 200)?,
                point("first", 105, 100)?,
                point("second", 205, 5)?,
            ],
        )?;
        confirmed(f.write(&b).await?)?;
        let spec = SummarySpec::new(
            b.stream().clone(),
            b.samples()[0].input().series.clone(),
            NonZeroU64::new(100).ok_or(Error::Invariant)?,
            CoveragePolicy::ObservedOnly,
            NonZeroU64::new(10),
        )?;
        let q = authorized(spec.clone(), window(100, 300)?, 1, AggregateOp::Increase)?;
        let all = authorized(spec, window(100, 300)?, 2, AggregateOp::Increase)?;
        recompute(&f, "cache", &all).await?;
        let baseline = f.store.aggregate(&all, None, deadline()?).await?.buckets;
        assert!(
            baseline
                .iter()
                .all(|b| b.completeness.contains(&Completeness::ResetBoundary))
        );
        let store = &f.store;
        let first = store.aggregate(&q, None, deadline()?).await?;
        let cursor = first.next.ok_or(Error::Invariant)?;
        confirmed(
            f.write(&batch("next-prior", vec![point("next-prior", 199, 1)?])?)
                .await?,
        )?;
        recompute(&f, "future-prior-cache", &all).await?;
        let revision: i64 =
            sqlx::query_scalar("SELECT max_input_revision FROM rss_ts_ch.summaries WHERE lo=200")
                .fetch_one(&f.admin)
                .await?;
        assert_eq!(revision, 2); // the bucket's own sample is revision 1; only its predecessor is 2
        let second = store.aggregate(&q, Some(&cursor), deadline()?).await?;
        assert_eq!(
            serde_json::to_value(vec![first.buckets[0].clone(), second.buckets[0].clone()])?,
            serde_json::to_value(baseline)?
        );
        assert_eq!(second.refreshed_through, None);
        let current = f.store.aggregate(&all, None, deadline()?).await?;
        // The late point at 199 itself resets bucket 100, but is the non-resetting
        // predecessor of bucket 200. Its input revision must be carried by that cache.
        assert!(
            current.buckets[0]
                .completeness
                .contains(&Completeness::ResetBoundary)
        );
        assert!(
            !current.buckets[1]
                .completeness
                .contains(&Completeness::ResetBoundary)
        );
        let cursor = first_cursor(&f, &q).await?;
        for (name, range, relevant) in [
            ("outside", window(10, 20)?, false),
            ("inside", window(95, 96)?, true),
        ] {
            let selection = q.request().spec().selection();
            f.maintain(
                name,
                MaintenanceAction::Delete {
                    selection: selection.clone(),
                    window: range,
                    restore_until: Timestamp::new(i64::MAX)?,
                },
            )
            .await?;
            f.maintain(
                &format!("{name}-restore"),
                MaintenanceAction::Restore {
                    selection,
                    window: range,
                    deletion_fence: id(name)?,
                },
            )
            .await?;
            let result = store.aggregate(&q, Some(&cursor), deadline()?).await;
            if relevant {
                assert!(matches!(result, Err(Error::SnapshotInvalidated)));
            } else {
                result?;
            }
        }
        Ok(())
    })
    .await
}
