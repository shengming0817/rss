use crate::{
    barrier,
    core_fixture::{definition, history_capacity},
    pg,
    support::*,
};
use anyhow::{Context, Result, ensure};
use rss_saga::{ErrorKind, Store};
use sqlx::types::Json;

#[tokio::test]
async fn concurrent_first_definitions_choose_one_body_without_an_orphan() -> Result<()> {
    pg::prove(async |db| {
        let run = Run::new();
        let c = run.control();
        let worker = store(db, &run).await?;
        let first = scope()?;
        let other = scope()?;
        let original = definition(&["one"])?;
        let conflicting = definition(&["two"])?;
        let pool = db.login.pool().await?;
        let mut tx = pool.begin().await?;
        let blocker = barrier::pid(&mut tx).await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(pg::TENANT)
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT rss_saga.register($1,$2,$3)")
            .bind(first.id())
            .bind(Json(&original))
            .bind(Json(history_capacity()?))
            .execute(&mut *tx)
            .await?;
        let commit = async {
            barrier::waiting(&db.admin, blocker, None).await?;
            tx.commit().await?;
            anyhow::Ok(())
        };
        let (failure, ()) = tokio::try_join!(
            async {
                anyhow::Ok(
                    worker
                        .register(other, &conflicting, history_capacity()?, &c)
                        .await
                        .err()
                        .context("competing body accepted")?,
                )
            },
            commit
        )?;
        ensure!(failure.kind() == ErrorKind::Conflict);
        let rows: Vec<(uuid::Uuid, serde_json::Value)> = sqlx::query_as(
            "SELECT saga_id,definition FROM rss_saga.instances
          JOIN rss_saga.definitions USING(tenant_id,contract,version)",
        )
        .fetch_all(&db.admin)
        .await?;
        ensure!(rows == [(first.id(), serde_json::to_value(original)?)]);
        Ok(())
    })
    .await
}
