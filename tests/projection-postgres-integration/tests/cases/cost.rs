use super::{support::*, workload::*};
use anyhow::ensure;
pub mod scale {
    use super::*;
    #[tokio::test]
    async fn management_work_tracks_pages_while_business_results_match() -> anyhow::Result<()> {
        prove(async |db, f| {
            let rows = events(f, 16)?;
            let single = sample(db, f, "single", &rows, None).await?;
            let small = sample(db, f, "four", &rows, Some(4)).await?;
            let large = sample(db, f, "sixteen", &rows, Some(16)).await?;
            let short = sample(db, f, "short", &rows[..2], Some(2)).await?;
            assert_eq!(
                (
                    single.transactions,
                    small.transactions,
                    large.transactions,
                    short.transactions
                ),
                (16, 4, 1, 1)
            );
            ensure!(
                large.management < small.management && small.management < single.management,
                "management cost did not decrease with larger pages"
            );
            ensure!(
                large.management < 2 * short.management,
                "one page grew from {} to {} management statements for eight times the rows",
                short.management,
                large.management
            );
            Ok(())
        })
        .await
    }
}
pub mod comparison {
    use super::*;
    #[tokio::test]
    #[ignore = "explicit baseline, workload and PostgreSQL configuration"]
    async fn record_candidate_sample() -> anyhow::Result<()> {
        let config: serde_json::Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
        prove(async |db, f| {
            let rows = observe(db, f, &config).await?;
            let status = std::process::Command::new("python3")
                .args(["compare_settlement.py", "--record-candidate"])
                .arg(serde_json::to_string(&rows)?)
                .arg("--binary")
                .arg(std::env::current_exe()?)
                .status()?;
            ensure!(
                status.success(),
                "candidate sample recording failed: {status}"
            );
            Ok(())
        })
        .await
    }
}
