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

#[tokio::test]
async fn empty_allocators_do_not_expand_eligible_head_work() -> Result<()> {
    run(Encoding::Utf8, scenario).await
}

async fn scenario(db: &Db) -> Result<()> {
    for n in 0..12 {
        let id = format!("cold-{n}");
        seed(db, &id, Some(&id), binding(1)?).await?;
    }
    let small = sample(db).await?;
    sqlx::query("INSERT INTO rss_transactional_messaging.outbox_partitions(tenant_id,domain,partition_key,prepared_by)
        SELECT $1::uuid,'orders','empty-'||n,pg_current_xact_id() FROM generate_series(1,2000) n")
        .bind(TENANT).execute(&db.owner).await?;
    let large = sample(db).await?;
    anyhow::ensure!(
        large < small * 2.0 + 100.0,
        "empty allocators increased examined rows from {small} to {large}"
    );
    Ok(())
}
