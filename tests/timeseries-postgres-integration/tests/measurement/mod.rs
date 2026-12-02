use super::*;
use anyhow::Context;
use rss_request_context::Clock;
use std::{process::Command, sync::Arc};

fn resident_kib() -> anyhow::Result<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()?;
    anyhow::ensure!(out.status.success(), "ps failed to sample resident memory");
    Ok(std::str::from_utf8(&out.stdout)?.trim().parse()?)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
    let caps = limits()?;
    let connections = concurrency as u32;
    let f = Arc::new(
        Fixture::with_connections(
            "pg-ts-write-load",
            StorageProfile::PostgreSQL,
            caps.clone(),
            connections,
        )
        .await?,
    );
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let mut tasks = tokio::task::JoinSet::new();
    let mut small = Vec::new();
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let sampler = tokio::spawn(async move {
        let mut peak = resident_kib()?;
        loop {
            tokio::select! {
                _ = &mut stopped => return anyhow::Ok(peak.max(resident_kib()?)),
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    peak = peak.max(tokio::task::spawn_blocking(resident_kib).await??);
                }
            }
        }
    });
    let start = Timer.now();
    for index in 0..2 * pairs {
        let size = if index % 2 == 0 { large } else { 1 };
        let points = (0..size)
            .map(|i| sample(&d, &format!("p{index}-{i}"), 1, i))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let input = batch(&format!("b{index}"), points)?;
        let fixture = f.clone();
        tasks.spawn(async move {
            let before = Timer.now();
            let receipt = confirmed(fixture.write(&input).await?)?;
            anyhow::ensure!(u64::from(receipt.new_samples()) == size);
            anyhow::Ok((
                index % 2 == 1,
                Timer.now().duration_since(before).as_micros(),
            ))
        });
        if tasks.len() >= concurrency {
            let (probe, micros) = tasks.join_next().await.context("missing write")???;
            if probe {
                small.push(micros);
            }
        }
    }
    while let Some(done) = tasks.join_next().await {
        let (probe, micros) = done??;
        if probe {
            small.push(micros);
        }
    }
    let elapsed = Timer.now().duration_since(start);
    let _ = stop.send(());
    let peak = sampler.await??;
    assert_eq!(f.count().await?, (pairs * (large + 1)) as i64);
    small.sort_unstable();
    println!(
        "{}",
        serde_json::json!({"measurement":config,"committed_samples":pairs*(large+1),"runtime_connections":connections,"prepare_batches":caps.max_prepare_batches.get(),"prepare_bytes":caps.max_prepare_bytes.get(),"samples_per_second":(pairs*(large+1)) as f64/elapsed.as_secs_f64(),"elapsed_seconds":elapsed.as_secs_f64(),"small_write_p99_us":small[(99*small.len()).div_ceil(100)-1],"peak_sampled_process_rss_kib":peak})
    );
    Ok(())
}
