use super::*;
use sqlx::Row;
const LIVE_SUFFIX: i32 = 128;
const PAGE: &str = include_str!("../../../../crates/observation-postgres/src/projection/page.sql");
#[tokio::test]
async fn short_and_empty_pages_seek_over_expired_history() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], measure_pages).await
}

async fn measure_pages(db: &pg::Database) -> anyhow::Result<()> {
    let store = store(db).await?;
    for (tenant, history) in [(pg::TENANT, 1024_i32), (pg::OTHER, 65536)] {
        let s = scope(tenant, "history", "one")?;
        activate(&store, &s, None).await?;
        sqlx::query("INSERT INTO rss_observation.batches(tenant_id,scope,batch_id,sequence,fingerprint,received_at,applicable,log_position)
                SELECT $1::uuid,$2,n::text,n,sha256(convert_to(n::text,'utf8')),1,true,n FROM generate_series(1,$3) n")
                .bind(tenant).bind(s.encode()?).bind(history).execute(&db.admin).await?;
        sqlx::query("INSERT INTO rss_observation.journals(tenant_id,last_position,expired_through) VALUES($1::uuid,$2,$2)").bind(tenant).bind(i64::from(history)).execute(&db.admin).await?;
        for i in 1..=LIVE_SUFFIX {
            store
                .receive(
                    &snapshot(&s, &format!("live-{i}"), (history + i) as u64)?,
                    deadline(),
                )
                .await?;
        }
        sqlx::raw_sql("ANALYZE rss_observation.journals; ANALYZE rss_observation.batches")
            .execute(&db.admin)
            .await?;
        plans(db, tenant, history).await?;
    }
    Ok(())
}
async fn plans(db: &pg::Database, tenant: &str, history: i32) -> anyhow::Result<()> {
    let mut tx = pg::begin(&db.writer, tenant).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "PREPARE journal_page(text,bigint,bigint,bigint) AS {PAGE}"
    )))
    .execute(&mut *tx)
    .await?;
    for mode in ["force_custom_plan", "force_generic_plan"] {
        sqlx::query("SELECT set_config('plan_cache_mode',$1,true)")
            .bind(mode)
            .execute(&mut *tx)
            .await?;
        for (after, count) in [
            (history, 8),
            (history + LIVE_SUFFIX - 2, 2),
            (history + LIVE_SUFFIX, 0),
        ] {
            let select = format!(
                "EXECUTE journal_page('{tenant}',{after},8,{})",
                Batch::MAX_ENCODED_BYTES
            );
            let positions: Vec<i64> = sqlx::query(sqlx::AssertSqlSafe(select.as_str()))
                .fetch_all(&mut *tx)
                .await?
                .iter()
                .map(|row| row.try_get::<Option<i64>, _>("log_position"))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect();
            assert_eq!(
                positions,
                (1..=count)
                    .map(|n| i64::from(after + n))
                    .collect::<Vec<_>>()
            );
            let statement = format!("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) {select}");
            let plan: serde_json::Value = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                .fetch_one(&mut *tx)
                .await?;
            plan::bounded(&plan[0]["Plan"], "batches", u64::try_from(count)?)?;
        }
    }
    sqlx::query("DEALLOCATE journal_page")
        .execute(&mut *tx)
        .await?;
    tx.rollback().await?;
    Ok(())
}
