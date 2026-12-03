use super::*;
use anyhow::Context;

async fn verify(f: &Fixture<'_>, d: &Definition, label: &str) -> anyhow::Result<(u64, u64)> {
    let start: i64 =
        f.ch.sql("SELECT toUnixTimestamp64Micro(now64(6))")
            .await?
            .trim()
            .parse()?;
    let b = stream_batch(d, "source", label, 5)?;
    let Outcome::Accepted(receipt) = f.write(&b).await? else {
        anyhow::bail!("unconfirmed target revision")
    };
    assert_eq!(receipt.new_samples(), 1);
    f.ch.sql("SYSTEM FLUSH LOGS query_log")
        .await
        .context("flush verification query log")?;
    // A dedicated database and tenant reader isolate this one write. Identify
    // its verification read by the server's structured log, independent of SQL formatting.
    let sql=format!("SELECT read_rows,ProfileEvents['SelectedMarks'] FROM system.query_log
        WHERE is_initial_query AND type='QueryFinish' AND initial_user='ch_reader' AND query_kind='Select'
        AND has(tables,'rss_ts_ch.raw') AND query_start_time_microseconds>=fromUnixTimestamp64Micro({start})
        FORMAT TabSeparated");
    let row =
        f.ch.sql(&sql)
            .await
            .context("read actual verification counters")?;
    let mut matches = row.lines();
    let (reads, marks) = matches
        .next()
        .and_then(|r| r.split_once('\t'))
        .context("missing actual verification read")?;
    anyhow::ensure!(matches.next().is_none(), "ambiguous verification reads");
    Ok((reads.parse()?, marks.parse()?))
}

#[tokio::test]
#[ignore = "revision pruning at fixed useful work"]
async fn verification_skips_unrelated_physical_history() -> anyhow::Result<()> {
    prove("ch-revision-scale", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let small = verify(&f, &d, "cold").await?;
        // Populate the same tenant/namespace in bounded blocks under the 1 GiB fixture limit.
        // The new batch's production verification SELECT must skip these unrelated revisions.
        // Use a snapshot of the one valid row, separate time partitions and a single
        // insert thread. Preparing noise must not repeatedly scan or merge the growing table.
        f.ch.sql("CREATE TABLE default.history_seed ENGINE=Memory AS SELECT * FROM rss_ts_ch.raw WHERE revision=1").await?;
        for partition in 1..=8 {
            // ClickHouse checks process RSS, including dirty allocator pages left by the
            // previous fixture INSERT. Return those pages before building the next part.
            f.ch.sql("SYSTEM JEMALLOC PURGE").await?;
            let time_base:i64=partition*2_592_000_000_000;
            let insert=format!("INSERT INTO rss_ts_ch.raw
                SELECT r.* REPLACE (concat('history-',toString(n.number)) AS sample_id,
                    toInt64(1000000) AS revision,toInt64({time_base}+n.number) AS observed_at)
                FROM default.history_seed r CROSS JOIN numbers(32768) AS n
                SETTINGS max_threads=1,max_insert_threads=1,max_block_size=1024,min_insert_block_size_rows=1024,min_insert_block_size_bytes=0");
            f.ch.sql(&insert).await.with_context(||format!("prepare history partition {partition}"))?;
        }
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw WHERE revision=1000000")
                .await?
                .trim(),
            "262144"
        );
        f.ch.sql("SYSTEM JEMALLOC PURGE").await?;
        let grown = verify(&f, &d, "with-history").await?;
        assert!(
            small.0 > 0 && grown.0 > 0 && grown.0 <= small.0 + 16384,
            "verification read_rows: {small:?} -> {grown:?}"
        );
        assert!(
            small.1 > 0 && grown.1 <= small.1 + 2,
            "selected marks: {small:?} -> {grown:?}"
        );
        Ok(())
    })
    .await
}
