use super::support::*;
use anyhow::Context as _;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Default)]
struct Pause {
    prefix: Notify,
    changed: Notify,
}
struct Recheck(Option<Arc<Pause>>);
impl PgEffect for Recheck {
    type Item = Event;
    const ISOLATION: rss_projection_postgres::EffectIsolation =
        rss_projection_postgres::EffectIsolation::ReadCommitted;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        s: &ProjectionScope,
        e: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        if e.id() == "filter" {
            return Ok(PgEffectOutcome::Filtered);
        }
        if e.id() == "last" {
            let state:(bool,Option<i64>,i64)=tx.with_connection(|conn| Box::pin(async {
                sqlx::query_as("SELECT EXISTS(SELECT FROM public.business_changes WHERE id='first'), position,
                (SELECT count(*) FROM rss_projection.receipts) FROM rss_projection.checkpoints").fetch_one(conn).await
            })).await?;
            assert_eq!(state, (true, None, 0));
            if let Some(pause) = &self.0 {
                pause.prefix.notify_one();
                pause.changed.notified().await;
            }
            let allowed: bool = tx
                .with_connection(|conn| {
                    Box::pin(async {
                        sqlx::query_scalar("SELECT allowed FROM public.business_rule")
                            .fetch_one(conn)
                            .await
                    })
                })
                .await?;
            if !allowed {
                return Err(rejected(e));
            }
        }
        Write.apply(tx, s, e).await
    }
}
#[tokio::test]
async fn late_business_recheck_rolls_back_the_page() -> anyhow::Result<()> {
    prove(recheck_page).await
}
async fn recheck_page(db: &crate::pg::Database, f: &Fixture) -> anyhow::Result<()> {
    let (pool, store) = repeatable_read_host(db, f).await?;
    let c = f.control();
    let claim = store.takeover(&f.scope, &DEFINITION, &c).await?;
    let pause = Arc::new(Pause::default());
    let exec = store.projection(claim, Recheck(Some(pause.clone())))?;
    let page = vec![
        f.event(0, "first")?,
        f.event(1, "first")?,
        f.event(2, "filter")?,
        f.event(3, "last")?,
    ];
    let change = async {
        pause.prefix.notified().await;
        durable(&db.admin, None, &[], &[]).await?;
        f.receipt("first", None, false).await?;
        sqlx::query("UPDATE public.business_rule SET allowed=false")
            .execute(&db.admin)
            .await?;
        pause.changed.notify_one();
        anyhow::Ok(())
    };
    let (error, ()) = tokio::try_join!(
        async {
            exec.execute_batch(None, page.clone(), &c)
                .await
                .err()
                .context("expected batch rejection")
        },
        change
    )?;
    assert_eq!(error.kind(), ErrorKind::Rejected);
    assert_eq!(
        error.diagnostic().and_then(|d| d.position()),
        Some(Position::new(3)?)
    );
    durable(&db.admin, None, &[], &[]).await?;
    sqlx::query("UPDATE public.business_rule SET allowed=true")
        .execute(&db.admin)
        .await?;
    let exec = store.projection(
        store.takeover(&f.scope, &DEFINITION, &c).await?,
        Recheck(None),
    )?;
    assert_eq!(
        exec.execute_batch(None, page, &c).await?,
        [
            ApplyOutcome::Applied,
            ApplyOutcome::Duplicate,
            ApplyOutcome::Filtered,
            ApplyOutcome::Applied
        ]
    );
    f.receipt("filter", Some(Position::new(3)?), true).await?;
    durable(
        &db.admin,
        Some(3),
        &["filter", "first", "last"],
        &["first", "last"],
    )
    .await?;
    pool.close().await;
    Ok(())
}
#[tokio::test]
async fn finish_revalidates_a_conflicting_tail_after_cursor_cas() -> anyhow::Result<()> {
    prove(finish_conflict).await
}
async fn finish_conflict(db: &crate::pg::Database, f: &Fixture) -> anyhow::Result<()> {
    let c = f.control();
    let worker = f.worker(Write).await?;
    worker.execute(None, &f.event(0, "seed")?, &c).await?;
    let mut tx = crate::pg::begin(&db.writer, crate::pg::TENANT).await?;
    sqlx::query("INSERT INTO public.business_changes VALUES('staged')")
        .execute(&mut *tx)
        .await?;
    let failure=sqlx::query("SELECT rss_projection.finish_batch(tenant_id,source_id,projection_id,generation,epoch,worker_token,position,
            ARRAY[1,2]::bigint[],ARRAY['first','seed'], $1, definition_identity) FROM rss_projection.checkpoints")
            .bind(vec![f.event(1,"first")?.fingerprint(), f.event(2,"changed")?.fingerprint()])
            .execute(&mut *tx).await.err().context("expected batch rejection")?;
    assert_eq!(
        failure
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("P1003")
    );
    tx.rollback().await?;
    f.receipt("first", Some(Position::new(0)?), false).await?;
    durable(&db.admin, Some(0), &["seed"], &["seed"]).await
}

async fn repeatable_read_host(
    db: &crate::pg::Database,
    f: &Fixture,
) -> anyhow::Result<(sqlx::PgPool, PgStore)> {
    sqlx::raw_sql("CREATE TABLE public.business_rule(allowed boolean NOT NULL);
            INSERT INTO public.business_rule VALUES(true); GRANT SELECT ON public.business_rule TO proof_writer;
            ALTER ROLE proof_writer SET default_transaction_isolation='repeatable read'").execute(&db.admin).await?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with((*db.writer.connect_options()).clone())
        .await?;
    let isolation: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&pool)
        .await?;
    assert_eq!(isolation, "repeatable read");
    let store = PgStore::new(pool.clone(), &f.control()).await?;
    Ok((pool, store))
}
