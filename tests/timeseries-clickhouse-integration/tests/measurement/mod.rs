//! Run an exact ignored workload with CI_MEASUREMENT specifying baseline (SHA), load.noise
//! (1..=32), and configuration.{profile,host}. Compare only identical load and build profiles.
use super::*;
use anyhow::{Context, ensure};
use serde_json::{Value as Json, json};
struct Workload {
    parameters: Json,
    noise: u32,
}
impl Workload {
    fn read() -> anyhow::Result<Self> {
        let parameters: Json = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
        let baseline = parameters["baseline"]
            .as_str()
            .context("missing comparison SHA")?;
        ensure!(
            baseline.len() == 40 && baseline.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected a full baseline SHA"
        );
        let noise = u32::try_from(
            parameters["load"]["noise"]
                .as_u64()
                .context("missing load.noise")?,
        )?;
        ensure!((1..=32).contains(&noise), "noise outside 1..=32");
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        ensure!(
            parameters["configuration"]["profile"] == profile
                && parameters["configuration"]["host"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty()),
            "supply actual build profile and comparison host"
        );
        Ok(Self { parameters, noise })
    }
    fn report(&self, name: &str, elapsed: Duration, units: u32) {
        println!(
            "{}",
            json!({"workload":name,"input":self.parameters,"elapsed_ns":elapsed.as_nanos(),"useful_units":units})
        );
    }
}

#[tokio::test]
#[ignore = "explicit admission workload"]
async fn fixed_admission() -> anyhow::Result<()> {
    let workload = Workload::read()?;
    prove("ch-measure-admit", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let sel = Selection::Resource {
            scope: d.spec().scope.clone(),
            subject: id("other")?,
            resource: id("resource")?,
            keys: Default::default(),
        };
        for n in 0..workload.noise {
            f.maintain(
                &format!("f{n}"),
                MaintenanceAction::Delete {
                    selection: sel.clone(),
                    window: window(i64::from(n), i64::from(n) + 1)?,
                    restore_until: Timestamp::new(i64::MAX)?,
                },
            )
            .await?;
        }
        let b = batch("target", vec![sample(&d, "target", 10, 3)?])?;
        let start = Timer.now();
        let receipt = confirmed(f.write(&b).await?)?;
        let elapsed = Timer.now().saturating_duration_since(start);
        assert_eq!(receipt.new_samples(), 1);
        workload.report("fixed_admission", elapsed, 1);
        Ok(())
    })
    .await
}
// Inspect the actual adapter SQL with its runtime role and tenant just before Delete.
async fn invalidation_work(f: &Fixture<'_>, selection: &Selection) -> anyhow::Result<Json> {
    let mut tx = f.pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(TENANT)
        .execute(&mut *tx)
        .await?;
    let plan: Json = sqlx::query_scalar(concat!(
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ",
        include_str!("../../../../crates/timeseries-clickhouse/src/invalidation_targets.sql")
    ))
    .bind(TENANT)
    .bind("metrics")
    .bind(5_i64)
    .bind(101_i64)
    .bind(serde_json::to_string(selection)?)
    .bind(15_i64)
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    let root = &plan[0]["Plan"];
    let rows = root["Actual Rows"]
        .as_u64()
        .context("missing actual rows")?;
    ensure!(rows == 1, "fixed invalidation must have one candidate");
    Ok(
        json!({"candidates":rows,"shared_hits":root["Shared Hit Blocks"].as_u64().context("missing buffer hits")?,
        "shared_reads":root["Shared Read Blocks"].as_u64().context("missing buffer reads")?}),
    )
}
#[tokio::test]
#[ignore = "explicit invalidation workload"]
async fn fixed_invalidation() -> anyhow::Result<()> {
    let workload = Workload::read()?;
    prove("ch-measure-invalidate", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let b = batch("seed", vec![sample(&d, "target", 10, 3)?])?;
        confirmed(f.write(&b).await?)?;
        let q = count_query(&b, 100 * i64::from(workload.noise + 1), workload.noise + 1)?;
        recompute(&f,"target",&count_query(&b,100,1)?).await?;
        let sel=q.request().spec().selection();
        let isolated=invalidation_work(&f,&sel).await?;
        recompute(&f, "cache", &q).await?;
        let grown=invalidation_work(&f,&sel).await?;
        let start = Timer.now();
        let result = f
            .maintain(
                "delete",
                MaintenanceAction::Delete {
                    selection: q.request().spec().selection(),
                    window: window(5, 15)?,
                    restore_until: Timestamp::new(i64::MAX)?,
                },
            )
            .await?;
        let elapsed = Timer.now().saturating_duration_since(start);
        assert!(matches!(result, MaintenanceProgress::Complete { .. }));
        let (dirty, total): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE dirty_from=0),count(*) FROM rss_ts_ch.summaries",
        )
        .fetch_one(&f.admin)
        .await?;
        assert_eq!((dirty, total), (1, i64::from(workload.noise + 1)));
        println!("{}",json!({"workload":"fixed_invalidation","input":workload.parameters,"elapsed_ns":elapsed.as_nanos(),
            "useful_units":dirty,"target_only":isolated,"with_unrelated_ranges":grown}));

        Ok(())
    })
    .await
}
#[tokio::test]
#[ignore = "explicit aggregate boundary workload"]
async fn aggregate_boundaries() -> anyhow::Result<()> {
    let workload = Workload::read()?;
    prove("ch-measure-boundaries", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let b = batch("seed", vec![sample(&d, "target", 90, 3)?])?;
        confirmed(f.write(&b).await?)?;
        let q = count_query(&b, 100, 1)?;
        let sel = q.request().spec().selection();
        for n in 0..workload.noise {
            f.maintain(
                &format!("d{n}"),
                MaintenanceAction::Delete {
                    selection: sel.clone(),
                    window: window(i64::from(n), i64::from(n) + 2)?,
                    restore_until: Timestamp::new(i64::MAX)?,
                },
            )
            .await?;
        }
        let start = Timer.now();
        let raw = f.store.aggregate(&q, None, deadline()?).await?;
        let online = Timer.now().saturating_duration_since(start);
        assert!(
            raw.refreshed_through.is_none()
                && matches!(raw.buckets[0].value, AggregateValue::Count(1))
        );
        let start = Timer.now();
        recompute(&f, "fold", &q).await?;
        let fold = Timer.now().saturating_duration_since(start);
        let cached = f.store.aggregate(&q, None, deadline()?).await?;
        assert!(
            cached.refreshed_through.is_some()
                && matches!(cached.buckets[0].value, AggregateValue::Count(1))
        );
        workload.report("aggregate_boundaries_raw", online, 1);
        workload.report("aggregate_boundaries_fold", fold, 1);
        Ok(())
    })
    .await
}
