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
    let count = |section: &str, key: &str, cap: u64| {
        config[section][key]
            .as_u64()
            .filter(|n| (1..=cap).contains(n))
            .with_context(|| format!("{section}.{key} must be in 1..={cap}"))
    };
    let pairs = count("load", "pairs", 10_000)?;
    let large = count("load", "large_samples", 4096)?;
    let concurrency = count("load", "concurrency", 64)? as usize;
    anyhow::ensure!(
        config["baseline"].as_str().is_some_and(|s| !s.is_empty())
            && config["configuration"]["host"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
        "missing baseline or host description"
    );
    anyhow::ensure!(
        pairs * (large + 1) <= 262_144,
        "measurement supports up to 262144 samples per run"
    );
    let connections = count("configuration", "connections", 32)? as u32;
    let hold = Duration::from_millis(count("configuration", "hold_ms", 2000)?);
    let mut caps = limits()?;
    caps.max_prepare_batches =
        NonZeroU32::new(count("configuration", "prepare_batches", 64)? as u32)
            .ok_or(Error::InvalidInput)?;
    if let Some(bytes) = config["configuration"].get("prepare_bytes") {
        caps.max_prepare_bytes = bytes
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .and_then(NonZeroU32::new)
            .context("invalid prepare_bytes")?;
    }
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
    let mut leases = Vec::new();
    for _ in 0..connections {
        leases.push(f.pool.acquire().await?);
    }
    let first_wave = concurrency.min(2 * pairs as usize);
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    let start = Timer.now();
    for index in 0..2 * pairs {
        let size = if index % 2 == 0 { large } else { 1 };
        let points = (0..size)
            .map(|i| {
                let mut point = sample(&d, &format!("p{index}-{i}"), 1, i)?.input().clone();
                point.stream = Stream::new(
                    d.spec().scope.clone(),
                    id(&format!("lane{}", index % concurrency as u64))?,
                    id("generation")?,
                );
                Ok(Sample::new(point)?)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let input = batch(&format!("b{index}"), points)?;
        let fixture = f.clone();
        let started = entered.clone();
        tasks.spawn(async move {
            let before = Timer.now();
            let write = fixture.write(&input);
            tokio::pin!(write);
            if (index as usize) < first_wave {
                tokio::select! { biased;
                    r = &mut write => anyhow::bail!("write finished while the pool was held: {r:?}"),
                    () = std::future::ready(()) => started.add_permits(1),
                }
            }
            let receipt = confirmed(write.await?)?;
            anyhow::ensure!(u64::from(receipt.new_samples()) == size);
            anyhow::Ok((index % 2 == 1, (Timer.now() - before).as_micros()))
        });
        if index as usize + 1 == first_wave {
            tokio::time::timeout(
                Duration::from_secs(10),
                entered.acquire_many(first_wave as u32),
            )
            .await??
            .forget();
            tokio::time::sleep(hold).await;
            leases.clear();
        }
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
    let elapsed = Timer.now() - start;
    let _ = stop.send(());
    let peak = sampler.await??;
    assert_eq!(f.count().await?, (pairs * (large + 1)) as i64);
    small.sort_unstable();
    println!(
        "{}",
        serde_json::json!({"measurement":config,"committed_samples":pairs*(large+1),"initial_writes_polled_with_full_pool":first_wave,"runtime_connections":connections,"prepare_batches":caps.max_prepare_batches.get(),"prepare_bytes":caps.max_prepare_bytes.get(),"samples_per_second":(pairs*(large+1)) as f64/elapsed.as_secs_f64(),"elapsed_seconds":elapsed.as_secs_f64(),"small_write_p99_us":small[(99*small.len()).div_ceil(100)-1],"peak_sampled_process_rss_kib":peak})
    );
    Ok(())
}
