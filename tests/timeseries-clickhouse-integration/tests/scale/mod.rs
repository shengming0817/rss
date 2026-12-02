use super::*;
use anyhow::Context;

async fn verify(
    f: &Fixture<'_>,
    d: &Definition,
    label: &str,
    revision: u32,
) -> anyhow::Result<(u64, u64)> {
    let b = stream_batch(d, "source", label, 5)?;
    let Outcome::Accepted(receipt) = f.write(&b).await? else {
        anyhow::bail!("unconfirmed target revision")
    };
    assert_eq!(receipt.new_samples(), 1);
    f.ch.sql("SYSTEM FLUSH LOGS")
        .await
        .context("flush verification query log")?;
    let sql=format!("SELECT read_rows,ProfileEvents['SelectedMarks'] FROM system.query_log
        WHERE type='QueryFinish' AND user='ch_reader'
        AND startsWith(query,'SELECT DISTINCT series,source,generation,observed_at,sequence,sample_id,digest,received_at,')
        AND position(query,'AND revision={revision} LIMIT')>0
        ORDER BY event_time_microseconds DESC LIMIT 1 FORMAT TabSeparated");
    let row =
        f.ch.sql(&sql)
            .await
            .context("read actual verification counters")?;
    let (reads, marks) = row
        .trim()
        .split_once('\t')
        .context("no verification query for the target revision")?;
    Ok((reads.parse()?, marks.parse()?))
}

#[tokio::test]
#[ignore = "revision pruning at fixed useful work"]
async fn verification_skips_unrelated_physical_history() -> anyhow::Result<()> {
    prove("ch-revision-scale", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let small = verify(&f, &d, "cold", 1).await?;
        // Populate the same tenant/namespace in bounded blocks under the 1 GiB fixture limit.
        // The new batch's production verification SELECT must skip these unrelated revisions.
        for block in 0..32 {
            let start = 100 + block * 8192;
            let insert = format!(
                "INSERT INTO rss_ts_ch.raw
                SELECT r.* REPLACE (concat('history-',toString(n.number)) AS sample_id,
                    toInt64(1000000) AS revision,toInt64(n.number) AS observed_at)
                FROM (SELECT * FROM rss_ts_ch.raw WHERE revision=1 AND sample_id='cold' LIMIT 1) r
                CROSS JOIN numbers({start},8192) AS n SETTINGS max_threads=1"
            );
            f.ch.sql(&insert)
                .await
                .with_context(|| format!("prepare history block {block}"))?;
        }
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw WHERE revision=1000000")
                .await?
                .trim(),
            "262144"
        );
        let grown = verify(&f, &d, "with-history", 2).await?;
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
