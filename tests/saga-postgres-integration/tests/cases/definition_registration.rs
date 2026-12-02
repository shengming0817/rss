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
        sqlx::query(
            "ALTER ROLE saga_runtime SET default_transaction_isolation = 'repeatable read'",
        )
        .execute(&db.admin)
        .await?;
        let pool = db.login.pool().await?;
        let isolation: String = sqlx::query_scalar("SHOW default_transaction_isolation")
            .fetch_one(&pool)
            .await?;
        ensure!(isolation == "repeatable read");
        let worker = rss_saga_postgres::PgStore::new(pool.clone(), &c).await?;
        for same in [true, false] {
            sqlx::query("TRUNCATE rss_saga.instances,rss_saga.definitions,rss_saga.journal")
                .execute(&db.admin)
                .await?;
            let first = scope()?;
            let other = scope()?;
            let original = definition(&["one"])?;
            let competing = if same {
                original.clone()
            } else {
                definition(&["two"])?
            };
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
            let (result, ()) = tokio::try_join!(
                async {
                    anyhow::Ok(
                        worker
                            .register(other, &competing, history_capacity()?, &c)
                            .await,
                    )
                },
                commit
            )?;
            if same {
                result?;
            } else {
                ensure!(
                    result.err().context("competing body accepted")?.kind() == ErrorKind::Conflict
                );
            }
            let rows: Vec<(uuid::Uuid, serde_json::Value)> = sqlx::query_as(
                "SELECT saga_id,definition FROM rss_saga.instances
          JOIN rss_saga.definitions USING(tenant_id,contract,version)",
            )
            .fetch_all(&db.admin)
            .await?;
            let body = serde_json::to_value(original)?;
            ensure!(rows.len() == if same { 2 } else { 1 });
            ensure!(
                rows.contains(&(first.id(), body.clone()))
                    && (!same || rows.contains(&(other.id(), body)))
            );
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_saga.definitions")
                .fetch_one(&db.admin)
                .await?;
            ensure!(count == 1);
        }
        Ok(())
    })
    .await
}
