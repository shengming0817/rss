use super::*;
use anyhow::Context;
use std::{process::Command, sync::Arc};

fn resident_kib() -> anyhow::Result<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()?;
    anyhow::ensure!(out.status.success(), "ps failed to sample resident memory");
    Ok(std::str::from_utf8(&out.stdout)?.trim().parse()?)
}
#[tokio::test]
#[ignore = "explicit paired write workload; requires CI_MEASUREMENT"]
async fn mixed_write_load() -> anyhow::Result<()> {
    let config: serde_json::Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
    let load = &config["load"];
    let count = |key: &str, cap: u64| {
        load[key]
            .as_u64()
            .filter(|n| (1..=cap).contains(n))
            .with_context(|| format!("load.{key} must be in 1..={cap}"))
    };
    let pairs = count("pairs", 10000)?;
    let large = count("large_samples", 4096)?;
    let concurrency = count("concurrency", 64)? as usize;
    anyhow::ensure!(
        !config["baseline"].is_null() && !config["configuration"].is_null(),
        "missing baseline or configuration"
    );
    let f = Arc::new(postgres("pg-ts-write-load").await?);
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let mut tasks = tokio::task::JoinSet::new();
    let mut small = Vec::new();
    let mut peak = resident_kib()?;
    let start = tokio::time::Instant::now();
    for index in 0..2 * pairs {
        let size = if index % 2 == 0 { large } else { 1 };
        let points = (0..size)
            .map(|i| sample(&d, &format!("p{index}-{i}"), 1, i))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let input = batch(&format!("b{index}"), points)?;
        let fixture = f.clone();
        tasks.spawn(async move {
            let before = tokio::time::Instant::now();
            let receipt = confirmed(fixture.write(&input).await?)?;
            anyhow::ensure!(u64::from(receipt.new_samples()) == size);
            anyhow::Ok((index % 2 == 1, before.elapsed().as_micros()))
        });
        if tasks.len() >= concurrency {
            let (probe, micros) = tasks.join_next().await.context("missing write")???;
            if probe {
                small.push(micros);
            }
            peak = peak.max(resident_kib()?);
        }
    }
    while let Some(done) = tasks.join_next().await {
        let (probe, micros) = done??;
        if probe {
            small.push(micros);
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(f.count().await?, (pairs * (large + 1)) as i64);
    small.sort_unstable();
    println!(
        "{}",
        serde_json::json!({"measurement":config,"committed_samples":pairs*(large+1),"elapsed_seconds":elapsed.as_secs_f64(),"small_write_p99_us":small[(99*small.len()).div_ceil(100)-1],"peak_sampled_process_rss_kib":peak})
    );
    Ok(())
}
