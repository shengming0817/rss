use crate::{
    core_fixture::{Effects, definition, protection, read_budget, registry},
    pg,
    support::*,
};
use anyhow::{Context, Result, ensure};
use rss_request_context::TenantId;
use rss_saga::{Executor, Scope, Status};
use std::sync::Arc;

#[tokio::test]
async fn same_instance_id_isolated_by_tenant_and_direct_write_denied() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let a = scope()?;
        let b = Scope::new(TenantId::parse(pg::OTHER)?, a.id());
        let d = definition(&["one"])?;
        let worker = Executor::new(
            store(db, &run).await?,
            protection()?,
            registry(d.clone(), Arc::new(Effects::default()), false)?,
            read_budget()?,
        );
        for s in [a, b] {
            register(worker.store(), s, &d, &run).await?;
            ensure!(worker.run(s, 1, &c).await?.head().status() == Status::Succeeded);
        }
        let pool = db.login.pool().await?;
        for s in [a, b] {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
                .bind(s.tenant().to_string())
                .execute(&mut *tx)
                .await?;
            let keys: Vec<Vec<u8>> = sqlx::query_scalar(
                "SELECT effect_key FROM rss_saga.journal WHERE saga_id=$1 ORDER BY seq",
            )
            .bind(s.id())
            .fetch_all(&mut *tx)
            .await?;
            let key = d
                .effect_key(s, 0, rss_saga::Phase::Forward)?
                .as_bytes()
                .to_vec();
            ensure!(keys == [key.clone(), key]);
            let err = sqlx::query("DELETE FROM rss_saga.journal WHERE saga_id=$1")
                .bind(s.id())
                .execute(&mut *tx)
                .await
                .err()
                .context("direct journal delete allowed")?;
            ensure!(err.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"));
            tx.rollback().await?;
        }
        Ok(())
    })
    .await
}
