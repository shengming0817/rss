use super::*;
#[tokio::test]
#[ignore = "revision pruning at fixed useful work"]
async fn verification_skips_unrelated_physical_history() -> anyhow::Result<()> {
    prove("ch-revision-scale", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let verify = async |label: &str, revision: u32| -> anyhow::Result<(u64, u64)> {
            let b = stream_batch(&d, "source", label, 5)?;
            let Outcome::Accepted(receipt) = f.write(&b).await? else {
                anyhow::bail!("unconfirmed target revision")
            };
            assert_eq!(receipt.new_samples(), 1);
            f.ch.sql("SYSTEM FLUSH LOGS").await?;
            let row=f.ch.sql(&format!("SELECT read_rows,ProfileEvents['SelectedMarks'] FROM system.query_log WHERE type='QueryFinish' AND user='ch_reader' AND startsWith(query,'SELECT DISTINCT series,source,generation,observed_at,sequence,sample_id,digest,received_at,') AND position(query,'AND revision={revision} LIMIT')>0 ORDER BY event_time_microseconds DESC LIMIT 1 FORMAT TabSeparated")).await?;
            let (reads, marks) = row.trim().split_once('\t').ok_or(Error::Invariant)?;
            Ok((reads.parse()?, marks.parse()?))
        };
        let small = verify("cold", 1).await?;
        // Same tenant and namespace as the real batch. The unrelated revision spans 32 granules.
        f.ch.sql("INSERT INTO rss_ts_ch.raw SELECT r.* REPLACE (concat('history-',toString(n.number)) AS sample_id,toInt64(1000000) AS revision,toInt64(n.number+100) AS observed_at) FROM rss_ts_ch.raw AS r CROSS JOIN numbers(262144) AS n WHERE r.sample_id='cold'").await?;
        assert_eq!(
            f.ch.sql("SELECT count() FROM rss_ts_ch.raw WHERE revision=1000000")
                .await?
                .trim(),
            "262144"
        );
        let grown = verify("with-history", 2).await?;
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
