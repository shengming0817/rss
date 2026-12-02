mod queries;
use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;

struct Sweep {
    calls: Vec<usize>,
    blocks: Vec<u64>,
}

async fn scan(caller: &Caller, s: Scope, size: u16) -> Result<Sweep> {
    let limit = BatchLimit::new(size)?;
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut sweep = Sweep {
        calls: Vec::new(),
        blocks: Vec::new(),
    };
    loop {
        let after = cursor.take();
        let (page, observed) = caller
            .attempt(s, move |store, tx| {
                Box::pin(async move {
                    let (page, observed) =
                        queries::observe(store.recover(tx, s, limit, after.as_ref())).await;
                    Ok((page?, observed))
                })
            })
            .await?
            .into_result()?;
        sweep.blocks.push(observed.page_blocks()?);
        if page.commands.is_empty() {
            break;
        }
        sweep.calls.push(observed.calls);
        for cmd in &page.commands {
            ensure!(
                cmd.status() == Status::Queued,
                "pending dispatch acquired a publication"
            );
            seen.push(cmd.spec().id().as_str().to_owned());
        }
        ensure!(seen.len() <= 33, "cursor repeated");
        cursor = Some(page.after.context("missing committed cursor")?);
    }
    assert_eq!(
        seen,
        (0..33).map(|i| format!("live-{i:02}")).collect::<Vec<_>>()
    );
    Ok(sweep)
}
#[tokio::test]
#[ignore = "accepted recovery page cost and terminal-history access"]
async fn roundtrips_grow_with_pages_and_skip_terminal_history() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(s, coord).await?;
        for i in 0..33 {
            let id = format!("live-{i:02}");
            let msg = message(&id, s, DOMAIN, b"pending")?;
            db.caller
                .queue(&id, s, coord, Delivery::Outbox(msg))
                .await?;
        }
        // Only the dedicated fixture administrator configures instrumentation. New runtime
        // sessions remain NOBYPASSRLS and run recover with their normal application grants.
        sqlx::raw_sql(
            "ALTER ROLE device_runtime SET session_preload_libraries='auto_explain';
            ALTER ROLE device_runtime SET auto_explain.log_min_duration=0;
            ALTER ROLE device_runtime SET auto_explain.log_level='notice';
            ALTER ROLE device_runtime SET auto_explain.log_analyze=on;
            ALTER ROLE device_runtime SET auto_explain.log_buffers=on;
            ALTER ROLE device_runtime SET auto_explain.log_timing=off;
            ALTER ROLE device_runtime SET auto_explain.log_format='json';
            ANALYZE rss_device_command.commands",
        )
        .execute(&db.owner)
        .await?;
        let reader =
            Caller::connect(db.pg, "device_runtime", DOMAIN, BatchLimit::default()).await?;
        let before = scan(&reader, s, 16).await?;
        seed_rows(db, s, 50_000, true).await?;
        sqlx::raw_sql("ANALYZE rss_device_command.commands")
            .execute(&db.owner)
            .await?;
        let after = scan(&reader, s, 16).await?;
        let small = scan(&reader, s, 4).await?;
        reader.runtime.close().await;
        // Each identical cursor may now need index descent and a distinct heap page per
        // returned row. A scan proportional to the added 50,000 rows exceeds that allowance.
        eprintln!(
            "active=33 width=16 history=0/50000 buffers={:?}/{:?}; SQL width=4/16={:?}/{:?}",
            before.blocks, after.blocks, small.calls, after.calls
        );
        assert_eq!(before.blocks.len(), 4);
        assert_eq!(before.blocks.len(), after.blocks.len());
        for (low, high) in before.blocks.into_iter().zip(after.blocks) {
            ensure!(
                high <= low + 16 + 4,
                "same cursor grew from {low} to {high} blocks"
            );
        }
        ensure!(
            small.calls.len() == 9 && after.calls.len() == 3,
            "missing partial tail page"
        );
        ensure!(
            after.calls.iter().all(|n| *n > 0)
                && after.calls.iter().max() <= small.calls.iter().max(),
            "per-page SQL grew with width"
        );
        ensure!(
            after.calls.iter().sum::<usize>() < small.calls.iter().sum::<usize>(),
            "fewer pages did not reduce SQL"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "accepted same-page cost of caller-selected recovery"]
async fn exact_publication_and_save_cost_is_bounded_per_page() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        let caller = &db.caller;
        caller.initialize(s, coord).await?;
        let mut costs = Vec::new();
        // A noncached or simple per-row query must contribute to the same cost metric.
        let observed = caller
            .attempt(s, |_, tx| {
                Box::pin(async move {
                    let (result, sql) = queries::observe(tx.with_connection(|c| {
                        Box::pin(async move {
                            sqlx::raw_sql("SELECT 1").execute(&mut *c).await?;
                            sqlx::query("SELECT $1::int")
                                .bind(2_i32)
                                .persistent(false)
                                .execute(c)
                                .await?;
                            Ok(())
                        })
                    }))
                    .await;
                    result?;
                    Ok(sql.calls)
                })
            })
            .await?
            .into_result()?;
        assert_eq!(
            observed, 2,
            "statement observer missed a simple or unnamed query"
        );
        for width in [1, 16] {
            let mut ids = Vec::new();
            for index in 0..width {
                let name = format!("exact-{width}-{index}");
                let msg = message(&name, s, DOMAIN, b"immutable")?;
                caller.queue(&name, s, coord, Delivery::Outbox(msg)).await?;
                ids.push(CommandId::parse(&name)?);
            }
            publish(caller, s, DOMAIN, width).await?;
            let store = caller.store.clone();
            let (count, rows) = caller
                .runtime
                .local_tx_with_context(
                    binding(s)?,
                    deadline(),
                    ExactCommandIds::new(&ids)?,
                    move |page, tx| {
                        Box::pin(async move {
                            let (result, sql) =
                                queries::observe(store.recover_exact(tx, s, *page)).await;
                            Ok((sql.calls, result?))
                        })
                    },
                )
                .await
                .into_result()?;
            assert_eq!(rows.len(), ids.len());
            for (row, id) in rows.into_iter().zip(ids) {
                let row = row.context("missing selected command")?;
                assert_eq!((row.spec().id(), row.status()), (&id, Status::Published));
                assert_eq!(caller.load(id.as_str(), s).await?, Some(row));
            }
            costs.push(count);
        }
        ensure!(
            costs[0] > 0 && costs[1] <= costs[0],
            "exact-page SQL grew with width: {costs:?}"
        );
        Ok(())
    })
    .await
}
