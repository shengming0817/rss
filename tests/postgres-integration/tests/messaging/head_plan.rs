use crate::db::*;
use anyhow::{Context, Result};
#[path = "plan_rows.rs"]
mod plan_rows;

async fn sample(db: &Db) -> Result<f64> {
    sqlx::raw_sql("ANALYZE rss_transactional_messaging.outbox; ANALYZE rss_transactional_messaging.outbox_partitions").execute(&db.owner).await?;
    let mut tx = db.owner.begin().await?;
    sqlx::raw_sql("SET LOCAL ROLE rss_tmsg_relay; SET LOCAL search_path=pg_catalog,rss_transactional_messaging,pg_temp").execute(&mut *tx).await?;
    let plan:serde_json::Value=sqlx::query_scalar("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) SELECT * FROM outbox_claim_window($1::uuid,'orders','-infinity',0,0,statement_timestamp(),8,false)")
        .bind(TENANT).fetch_one(&mut *tx).await?;
    tx.rollback().await?;
    let root = &plan[0]["Plan"];
    assert_eq!(
        root["Actual Rows"]
            .as_u64()
            .context("missing plan cardinality")?,
        8
    );
    let examined = plan_rows::examined(root);
    anyhow::ensure!(examined > 0.0, "missing underlying Outbox plan");
    Ok(examined)
}

async fn append_hot(db: &Db, start: usize, end: usize) -> Result<()> {
    let bodies = (start..end)
        .map(|n| Ok(message(&format!("hot-{n}"), TENANT, Some("hot"))?.canonical_bytes()))
        .collect::<Result<Vec<_>>>()?;
    let mut tx = db.writer.begin().await?;
    prepare(&mut tx, "orders", "hot").await?;
    sqlx::query(
        "SELECT rss_transactional_messaging.append_outbox(body,$2) FROM unnest($1::bytea[]) body",
    )
    .bind(bodies)
    .bind(serde_json::json!({"trace":null,"tenant_authority":null}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn physical_work_tracks_eligible_heads_as_hot_successors_grow() -> Result<()> {
    run(
        Encoding::Utf8,
        physical_work_tracks_eligible_heads_as_hot_successors_grow_on,
    )
    .await
}

async fn physical_work_tracks_eligible_heads_as_hot_successors_grow_on(db: &Db) -> Result<()> {
    for n in 0..12 {
        let id = format!("cold-{n}");
        seed(db, &id, Some(&id), binding(1)?).await?;
    }
    append_hot(db, 0, 128).await?;
    let small = sample(db).await?;
    append_hot(db, 128, 1152).await?;
    let large = sample(db).await?;
    anyhow::ensure!(
        large < small * 2.0 + 100.0,
        "hot successors increased examined rows from {small} to {large}"
    );
    Ok(())
}
