use super::*;
use rss_request_context::TenantId;

#[test]
fn repeats_only_reuse_the_complete_series() -> anyhow::Result<()> {
    let scope = Scope::new(
        TenantId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")?,
        Id::new("metrics")?,
    );
    let series = |key: &str| -> anyhow::Result<Series> {
        let d = Definition::new(DefinitionSpec {
            scope: scope.clone(),
            key: Id::new(key)?,
            version: 1,
            unit: Id::new("units")?,
            metric: Metric::Gauge {
                number: NumberKind::U64,
            },
            dimensions: DimensionRules {
                allowed: Default::default(),
                required: Default::default(),
                max_count: 0,
                max_value_bytes: 256,
                max_total_bytes: 32768,
            },
        })?;
        Ok(Series::new(
            d,
            Id::new("device")?,
            Id::new("resource")?,
            Default::default(),
        )?)
    };
    let first = &series("first")?;
    let other = &series("second")?;
    let mut spec = first.definition().spec().clone();
    spec.unit = Id::new("changed")?;
    let different = Series::new(
        Definition::new(spec)?,
        first.subject().clone(),
        first.resource().clone(),
        first.dimensions().clone(),
    )?;
    let input = [first, other, &different, other, first, &different];
    let mut cache = HashMap::with_hasher(RandomState::new());
    let mut output = Vec::new();
    for series in input {
        push_series(&mut cache, &mut output, series)?;
    }
    assert_eq!(cache.len(), 3);
    assert_eq!(output.len(), input.len());
    for (actual, expected) in output.iter().zip(input) {
        assert_eq!(actual, expected.digest()?.as_bytes());
    }
    Ok(())
}
