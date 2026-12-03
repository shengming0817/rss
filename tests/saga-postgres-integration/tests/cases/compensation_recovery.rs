use crate::{
    core_fixture::{Action, Effects, definition, protection, read_budget},
    pg,
    support::*,
};
use anyhow::{Context, Result, ensure};
use rss_saga::*;
use rss_saga_postgres::CloseOutcome;
use std::sync::{Arc, OnceLock};

#[derive(Clone, Default)]
struct Undo(Arc<OnceLock<(EffectKey, String)>>);
impl Step for Undo {
    type Receipt = String;
    fn name(&self) -> &str {
        "one"
    }
    fn receipt_schema(&self) -> &str {
        "receipt.v1"
    }
    async fn execute(&self, _: EffectContext) -> EffectOutcome<String> {
        EffectOutcome::Applied("original".into())
    }
    async fn probe(&self, _: EffectContext) -> ProbeOutcome<String> {
        ProbeOutcome::Unknown
    }
    async fn compensate(&self, c: EffectContext, r: String) -> EffectOutcome<()> {
        assert!(
            self.0.set((c.idempotency_key().clone(), r)).is_ok(),
            "reapplied compensation"
        );
        EffectOutcome::Unknown
    }
    async fn probe_compensation(&self, c: EffectContext, r: String) -> ProbeOutcome<()> {
        if self.0.get() == Some(&(c.idempotency_key().clone(), r)) {
            ProbeOutcome::Applied(())
        } else {
            ProbeOutcome::Unknown
        }
    }
}
#[tokio::test]
async fn reopened_pending_undo_uses_original_receipt_and_key() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let s = scope()?;
        let d = definition(&["one", "two"])?;
        let undo = Undo::default();
        let registry = || {
            let builder = DefinitionBuilder::new(d.clone())?
                .step(undo.clone())?
                .step(Action {
                    name: "two",
                    fail: true,
                    effects: Arc::new(Effects::default()),
                })?;
            anyhow::Ok(Registry::builder().register(builder)?.finish())
        };
        let worker = Executor::new(
            store(db, &run).await?,
            protection()?,
            registry()?,
            read_budget()?,
        );
        register(worker.store(), s, &d, &run).await?;
        ensure!(
            worker
                .run(s, 9, &c)
                .await
                .err()
                .context("unconfirmed undo acknowledged")?
                .kind()
                == ErrorKind::EffectUnknown
        );
        ensure!(worker.store().close(&c).await == CloseOutcome::Drained);
        let before = history(db, s).await?;
        let key = d.effect_key(s, 0, Phase::Compensation)?;
        ensure!(undo.0.get() == Some(&(key.clone(), "original".into())));
        let pending = before.last().ok_or(ErrorKind::Integrity)?;
        ensure!(pending.1 == "CompensationIntent" && pending.3 == key.as_bytes().as_slice());
        let fresh = Executor::new(
            store(db, &run).await?,
            protection()?,
            registry()?,
            read_budget()?,
        );
        ensure!(fresh.run(s, 9, &c).await?.head().status() == Status::Compensated);
        let mut expected = before.clone();
        expected.push((
            pending.0 + 1,
            "CompensationApplied".into(),
            pending.2,
            pending.3.clone(),
            false,
        ));
        ensure!(history(db, s).await? == expected);
        Ok(())
    })
    .await
}
