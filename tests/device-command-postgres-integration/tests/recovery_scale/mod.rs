use super::support::*;
use anyhow::{Context, Result, ensure};
use rss_device_command::*;
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use serde_json::Value;
use sqlx::PgConnection;

async fn calls(tx: &mut PgTransaction<'_>) -> Result<i64, PgError> {
    tx.with_connection(|c| {
        Box::pin(async move {
            sqlx::query_scalar(
                "SELECT coalesce(sum(generic_plans+custom_plans),0)::bigint
             FROM pg_prepared_statements WHERE statement NOT LIKE '%pg_prepared_statements%'",
            )
            .fetch_one(c)
            .await
        })
    })
    .await
}
/// Explain the SELECT actually prepared by recover, using its original bindings and runtime login.
async fn buffers(
    conn: &mut PgConnection,
    s: Scope,
    size: u16,
    cursor: Option<String>,
) -> Result<u64, sqlx::Error> {
    let sql:String=sqlx::query_scalar("SELECT statement FROM pg_prepared_statements WHERE statement LIKE 'SELECT *,claim_id::text AS issuance,%'
        AND statement LIKE '%terminal_at IS NULL%' AND (position('$5' in statement)>0)=$1 LIMIT 1")
        .bind(cursor.is_some()).fetch_one(&mut *conn).await?;
    let explain = sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) {sql}"));
    let mut q = sqlx::query_scalar::<_, Value>(explain)
        .bind(s.tenant().to_string())
        .bind(s.device().as_uuid().to_string())
        .bind(i64::from(size))
        .bind(false);
    if let Some(cursor) = cursor {
        q = q.bind(cursor);
    }
    let result = q.fetch_one(conn).await?;
    let node = &result[0]["Plan"];
    let blocks = |field: &str| {
        node[field]
            .as_u64()
            .ok_or_else(|| sqlx::Error::Protocol(format!("missing plan statistic {field}")))
    };
    Ok(blocks("Shared Hit Blocks")? + blocks("Shared Read Blocks")?)
}
async fn scan(db: &Db<'_>, s: Scope, size: u16) -> Result<Vec<i64>> {
    let limit = BatchLimit::new(size)?;
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut costs = Vec::new();
    let history_pages: i64 = sqlx::query_scalar(
        "SELECT pg_relation_size('rss_device_command.commands')/current_setting('block_size')::bigint",
    )
    .fetch_one(&db.owner)
    .await?;
    loop {
        let after = cursor.take();
        let (page, roundtrips, blocks) = db
            .caller
            .attempt(s, move |st, tx| {
                Box::pin(async move {
                    let before = calls(tx).await?;
                    let page = st.recover(tx, s, limit, after.as_ref()).await?;
                    let count = calls(tx).await? - before;
                    let cursor = after.map(|id| id.as_str().to_owned());
                    let blocks = tx
                        .with_connection(move |conn| Box::pin(buffers(conn, s, size, cursor)))
                        .await?;
                    Ok((page, count, blocks))
                })
            })
            .await?
            .into_result()?;
        ensure!(
            blocks < u64::try_from(history_pages)?,
            "page visited {blocks} buffers for a {history_pages}-page history"
        );
        if page.commands.is_empty() {
            break;
        }
        ensure!(
            page.commands.len() == usize::from(size),
            "incomplete active page"
        );
        for cmd in &page.commands {
            ensure!(
                cmd.status() == Status::Published,
                "missing durable publication"
            );
            seen.push(cmd.spec().id().as_str().to_owned());
        }
        ensure!(seen.len() <= 32, "cursor repeated");
        costs.push(roundtrips);
        cursor = Some(page.after.context("missing committed continuation")?);
    }
    assert_eq!(
        seen,
        (0..32).map(|i| format!("live-{i:02}")).collect::<Vec<_>>()
    );
    eprintln!(
        "active=32 page={size} SQL per nonempty page={costs:?} history_pages={history_pages}"
    );
    Ok(costs)
}
#[tokio::test]
#[ignore = "accepted recovery page cost and terminal-history access"]
async fn roundtrips_grow_with_pages_and_skip_terminal_history() -> Result<()> {
    run(async |db| {
        let mut costs = Vec::new();
        for (tenant, size) in [(TENANT, 4), (OTHER, 16)] {
            let s = scope(tenant, DEVICE)?;
            let coord = Coordinate::new(1, 1)?;
            db.caller.initialize(s, coord).await?;
            seed_rows(db, s, 50_000, true).await?;
            for i in 0..32 {
                let id = format!("live-{i:02}");
                db.caller
                    .queue(
                        &id,
                        s,
                        coord,
                        Delivery::Outbox(message(&format!("{size}-{i}"), s, DOMAIN, b"dispatch")?),
                    )
                    .await?;
            }
            publish(&db.caller, s, DOMAIN, 32).await?;
            sqlx::raw_sql("ANALYZE rss_device_command.commands")
                .execute(&db.owner)
                .await?;
            costs.push(scan(db, s, size).await?);
        }
        let [small, large] = costs.as_slice() else {
            anyhow::bail!("missing page comparison")
        };
        ensure!(
            small.len() == 8
                && large.len() == 2
                && large.iter().all(|n| *n > 0)
                && large.iter().max() <= small.iter().max(),
            "per-page SQL grew with page width"
        );
        ensure!(
            large.iter().sum::<i64>() < small.iter().sum::<i64>(),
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
                            let before = calls(tx).await?;
                            let rows = store.recover_exact(tx, s, *page).await?;
                            Ok((calls(tx).await? - before, rows))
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
