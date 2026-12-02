use super::*;
use anyhow::Context;
use serde_json::Value;
use sqlx::{Connection, PgConnection};
use std::io::{Read, Seek};
use tracing_subscriber::util::SubscriberInitExt;

#[tokio::test]
async fn candidate_window_and_current_epoch_seek_past_old_identities() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], measure_windows).await
}

async fn measure_windows(db: &pg::Database) -> anyhow::Result<()> {
    let store = store(db).await?;
    let maint = maintenance(db).await?;
    for (tenant, history, epochs) in [(pg::TENANT, 1024_i32, 128_i32), (pg::OTHER, 32768, 2048)] {
        let old = scope(tenant, "family", "old")?;
        let mut tx = pg::begin(&db.writer, tenant).await?;
        sqlx::query("SELECT rss_observation.activate(jsonb_set($1::text::jsonb,'{epoch}',to_jsonb(n::text))::text,nullif(n-1,0),$3,$4)
                FROM generate_series(1,$2::integer) n ORDER BY n").bind(old.encode()?).bind(epochs).bind(Policy::new(1,1,86400)?.encode()?).bind(State::initial().encode()?).execute(&mut *tx).await?;
        tx.commit().await?;
        activate(&store, &old, Some(epochs as u64)).await?;
        sqlx::query("INSERT INTO rss_observation.batches(tenant_id,scope,batch_id,sequence,fingerprint,received_at,applicable)
                SELECT $1::uuid,$2,n::text,n,sha256(convert_to(n::text,'utf8')),1,false FROM generate_series(1,$3) n")
                .bind(tenant).bind(old.encode()?).bind(history).execute(&db.admin).await?;
        // Superseding, unlike explicit retire, actually executes the latest-epoch lookup.
        activate(
            &store,
            &scope(tenant, "family", "next")?,
            Some(epochs as u64 + 1),
        )
        .await?;
        sqlx::raw_sql("ANALYZE rss_observation.batches; ANALYZE rss_observation.streams")
            .execute(&db.admin)
            .await?;
        for mode in ["force_custom_plan", "force_generic_plan"] {
            let plans = measure(db, &old, mode, history - 4).await?;
            check_windows(&plans)?;
        }
    }
    maint.close(deadline()).await?;
    Ok(())
}
async fn measure(
    db: &pg::Database,
    scope: &Scope,
    mode: &str,
    after: i32,
) -> anyhow::Result<Vec<Value>> {
    let mut c = PgConnection::connect_with(&db.admin.connect_options()).await?;
    sqlx::raw_sql("LOAD 'auto_explain'; SET auto_explain.log_nested_statements=on; SET auto_explain.log_analyze=on;
        SET auto_explain.log_buffers=on; SET auto_explain.log_timing=off; SET auto_explain.log_format=json;
        SET auto_explain.log_level=notice; SET auto_explain.log_min_duration=0; SET SESSION AUTHORIZATION proof_reader").execute(&mut c).await?;
    let mut tx = c.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('plan_cache_mode',$2,true)")
        .bind(scope.tenant().to_string())
        .bind(mode)
        .execute(&mut *tx)
        .await?;
    let mut file = tempfile::tempfile()?;
    let log = tracing_subscriber::fmt()
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_ansi(false)
        .with_env_filter("sqlx::postgres::notice=info")
        .with_writer(file.try_clone()?)
        .finish();
    let guard = log.set_default();
    let scanned: i32 = sqlx::query_scalar(
        "SELECT scanned FROM rss_observation.reclaim($1,100,0,$2::integer::numeric,4)",
    )
    .bind(scope.encode()?)
    .bind(after)
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    drop(guard);
    assert_eq!(scanned, 4);
    file.rewind()?;
    let mut notices = String::new();
    file.read_to_string(&mut notices)?;
    notices
        .split("plan:\n")
        .skip(1)
        .map(|s| {
            serde_json::Deserializer::from_str(s)
                .into_iter::<Value>()
                .next()
                .context("empty nested plan")?
                .context("invalid nested plan")
        })
        .collect()
}

fn limited_relation(node: &Value, table: &str, limited: bool) -> bool {
    let limited = limited || node["Node Type"] == "Limit";
    (limited && node["Relation Name"] == table)
        || node["Plans"].as_array().is_some_and(|children| {
            children
                .iter()
                .any(|child| limited_relation(child, table, limited))
        })
}

fn check_windows(plans: &[Value]) -> anyhow::Result<()> {
    for (table, window) in [("batches", 4), ("streams", 1)] {
        let windows: Vec<_> = plans
            .iter()
            .map(|p| &p["Plan"])
            .filter(|p| limited_relation(p, table, false))
            .collect();
        anyhow::ensure!(!windows.is_empty(), "missing bounded {table} scan");
        for plan in windows {
            plan::bounded(plan, table, window)?;
        }
    }
    Ok(())
}
