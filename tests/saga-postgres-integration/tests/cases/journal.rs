use crate::{core_fixture::definition, pg, support::*};
use anyhow::{Context, Result, ensure};
use rss_saga::Status;
use rss_saga_postgres::CloseOutcome;

#[tokio::test]
async fn intent_precedes_action_and_completion_reopens_with_receipt() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let s = scope()?;
        let d = definition(&["one"])?;
        let paused = PausedStep::default();
        let (worker, _) = single(store(db, &run).await?, &d, paused.clone())?;
        register(worker.store(), s, &d, &run).await?;
        let observe = async {
            paused.entered.notified().await;
            assert_forward(db, s, &d, false).await?;
            paused.finish.notify_one();
            anyhow::Ok(())
        };
        let (report, ()) = tokio::try_join!(async { Ok(worker.run(s, 1, &c).await?) }, observe)?;
        ensure!(report.head().status() == Status::Succeeded);
        ensure!(worker.store().close(&c).await == CloseOutcome::Drained);
        assert_forward(db, s, &d, true).await?;
        let (fresh, witness) = single(store(db, &run).await?, &d, PausedStep::default())?;
        let reference = report.success.context("missing success")?;
        ensure!(fresh.success_receipt(&reference, &witness, &c).await? == "original receipt");
        Ok(())
    })
    .await
}
