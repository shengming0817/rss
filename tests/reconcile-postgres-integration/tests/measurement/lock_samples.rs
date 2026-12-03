//! Isolated replay. PostgreSQL samples its own clock around the actual scan-row lock.
use super::{Configuration, Load, pg, support::SCHEMA};
use anyhow::{Context, ensure};
use serde_json::{Value, json};
use sqlx::PgPool;

const CLOCK: &str = "(extract(epoch FROM clock_timestamp())*1000000)::bigint";

async fn install(admin: &PgPool) -> anyhow::Result<()> {
    let (_, source) = SCHEMA
        .1
        .split_once("CREATE FUNCTION rss_reconcile.claim_due(")
        .context("missing claim function")?;
    let (body, _) = source
        .split_once("END $$;")
        .context("missing end of claim body")?;
    let mut probe = format!("CREATE FUNCTION measure.claim_due({body}END $$;");
    // Keep the scan algorithm from the revision under measurement. Reject changed probe points.
    for (anchor, replacement) in [
        ("claims rss_reconcile.targets[],more boolean)", "claims rss_reconcile.targets[],more boolean,before_us bigint,locked_us bigint,leaving_us bigint)".into()),
        (" SELECT * INTO scan FROM", format!(" before_us:={CLOCK};\n SELECT * INTO scan FROM")),
        (" IF NOT FOUND THEN RETURN NEXT; RETURN; END IF;", format!(" IF NOT FOUND THEN RETURN NEXT; RETURN; END IF;\n locked_us:={CLOCK};")),
        (" RETURN NEXT;\nEND $$;", format!(" leaving_us:={CLOCK};\n RETURN NEXT;\nEND $$;")),
    ] {
        ensure!(probe.matches(anchor).count()==1, "ambiguous scan lock probe {anchor}");
        probe = probe.replace(anchor, &replacement);
    }
    let mut tx = admin.begin().await?;
    sqlx::raw_sql("CREATE SCHEMA measure AUTHORIZATION proof_owner; SET LOCAL ROLE proof_owner;
        CREATE TABLE measure.same_ticket(n int);
        CREATE FUNCTION measure.count_ticket() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN INSERT INTO measure.same_ticket VALUES(1); RETURN NULL; END $$;
        CREATE TRIGGER count_ticket AFTER UPDATE OF waiting_ticket ON rss_reconcile.target_resources FOR EACH ROW
        WHEN (OLD.waiting_ticket IS NOT DISTINCT FROM NEW.waiting_ticket) EXECUTE FUNCTION measure.count_ticket()")
        .execute(&mut *tx).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(probe))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA measure FROM PUBLIC;
        GRANT USAGE ON SCHEMA measure TO proof_writer; GRANT EXECUTE ON FUNCTION measure.claim_due(uuid,text,int,int,bigint) TO proof_writer")
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn sample(pool: &PgPool, limit: i32, budget: i32) -> anyhow::Result<Option<(i64, i64)>> {
    let mut tx = pg::begin(pool, pg::TENANT).await?;
    let (before, locked, leaving, claims): (i64,Option<i64>,Option<i64>,String) = sqlx::query_as(
        "SELECT before_us,locked_us,leaving_us,to_json(claims)::text FROM measure.claim_due($1::uuid,'measure',$2,$3,60000)"
    ).bind(pg::TENANT).bind(limit).bind(budget).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let after: i64 =
        sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint")
            .fetch_one(pool)
            .await?;
    if claims != "[]" {
        let mut release = pg::begin(pool, pg::TENANT).await?;
        sqlx::query("SELECT rss_reconcile.release(tenant_id,reconciler,entity,token,epoch)
            FROM jsonb_to_recordset($1::text::jsonb) c(tenant_id uuid,reconciler text,entity text,token uuid,epoch bigint)")
            .bind(claims).execute(&mut *release).await?;
        release.commit().await?;
    }
    match (locked, leaving) {
        (Some(start), Some(end)) if before <= start && start <= end && end <= after => {
            Ok(Some((end - start, after - before)))
        }
        (None, None) => Ok(None),
        _ => anyhow::bail!("incomplete PostgreSQL scan-lock clock bounds"),
    }
}

pub(super) async fn replay(
    db: &pg::Database,
    load: &Load,
    cfg: &Configuration,
) -> anyhow::Result<Value> {
    install(&db.admin).await?;
    let mut workers = tokio::task::JoinSet::new();
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(cfg.workers.get() as usize));
    for _ in 0..cfg.workers.get() {
        let (pool, start, calls, limit, budget) = (
            db.writer.clone(),
            start.clone(),
            load.calls_per_worker.get(),
            i32::try_from(cfg.claim_limit)?,
            i32::try_from(cfg.scan_budget)?,
        );
        workers.spawn(async move {
            let mut bounds = Vec::new();
            start.wait().await;
            for _ in 0..calls {
                if let Some(pair) = sample(&pool, limit, budget).await? {
                    bounds.push(pair);
                }
            }
            anyhow::Ok(bounds)
        });
    }
    let mut bounds = Vec::new();
    while let Some(worker) = workers.join_next().await {
        bounds.extend(worker??);
    }
    ensure!(!bounds.is_empty(), "no scan lock acquired during replay");
    let (mut low, mut high): (Vec<_>, Vec<_>) = bounds.into_iter().unzip();
    low.sort_unstable();
    high.sort_unstable();
    let range = |percent: usize| {
        let i = (low.len() * percent).div_ceil(100) - 1;
        [low[i], high[i]]
    };
    let updates: i64 = sqlx::query_scalar("SELECT count(*) FROM measure.same_ticket")
        .fetch_one(&db.admin)
        .await?;
    Ok(
        json!({"calls":load.calls_per_worker.get()*cfg.workers.get(),"same_ticket_updates":updates,
              "acquired_scan_locks":low.len(),"scan_lock_p50_us_bounds":range(50usize),"scan_lock_p95_us_bounds":range(95usize)}),
    )
}
