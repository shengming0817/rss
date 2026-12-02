use crate::{barrier, pg, support::*};
use rss_reconcile::{ErrorKind, ResourceSet};
use rss_reconcile_postgres::{PgOperationError, PgStore, PgTransaction};

async fn business(tx: &mut PgTransaction<'_>, id: &'static str) -> Result<(), PgOperationError> {
    tx.with_connection(move |conn| {
        Box::pin(async move {
            sqlx::query("INSERT INTO public.business_changes VALUES ($1)")
                .bind(id)
                .execute(conn)
                .await?;
            Ok(())
        })
    })
    .await
}

async fn durable(db: &pg::Database, id: &str) -> anyhow::Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM public.business_changes WHERE id=$1),
        (SELECT count(*) FROM rss_reconcile.targets WHERE entity=$1),
        (SELECT count(*) FROM rss_reconcile.target_resources WHERE entity=$1 AND resource='business')")
        .bind(id).fetch_one(&db.admin).await?)
}

#[tokio::test]
async fn business_and_schedule_share_settlement_including_unacknowledged_commit()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], settlement).await
}

async fn settlement(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let store = PgStore::new(db.writer.clone(), &c).await?;
    confirmed(db, &store, &c).await?;
    let mut blocker = barrier::hold_commit(&db.admin).await?;
    let t = target(pg::TENANT, "atomic", "unknown")?;
    let keys = ResourceSet::new(t.scope().tenant(), ["business"])?;
    let attempt = store.wake_with(&t, &keys, &c, (), |_, tx| Box::pin(business(tx, "unknown")));
    let (outcome, retired) = tokio::join!(
        attempt,
        barrier::cancel_commit(&db.admin, &mut blocker, &budget.cancel, || Ok(()))
    );
    let pid = retired?;
    assert!(matches!(outcome,Err(e) if e.kind()==ErrorKind::CommitUnknown));
    blocker.rollback().await?;
    barrier::wait_retired(&db.admin, pid).await?;
    assert!(matches!(
        durable(db, "unknown").await?,
        (0, 0, 0) | (1, 1, 1)
    ));
    Ok(())
}

async fn confirmed(
    db: &pg::Database,
    store: &PgStore,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    for (id, commit) in [("commit", true), ("rollback", false)] {
        let t = target(pg::TENANT, "atomic", id)?;
        let keys = ResourceSet::new(t.scope().tenant(), ["business"])?;
        let attempt = store
            .wake_with(&t, &keys, c, (), move |_, tx| {
                Box::pin(async move {
                    business(tx, id).await?;
                    if commit {
                        Ok(())
                    } else {
                        Err(PgOperationError::rejected())
                    }
                })
            })
            .await;
        if commit {
            attempt?;
        } else {
            assert!(matches!(attempt,Err(e) if e.kind()==ErrorKind::Permanent));
        }
        let expected = i64::from(commit);
        assert_eq!(durable(db, id).await?, (expected, expected, expected));
    }
    Ok(())
}

#[tokio::test]
async fn rollback_failure_retires_the_connection_and_discards_all_staged_writes()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], rollback_failure).await
}

async fn rollback_failure(db: &pg::Database) -> anyhow::Result<()> {
    let budget = Budget::default();
    let c = budget.control();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(db.writer.connect_options().as_ref().clone())
        .await?;
    let store = PgStore::new(pool.clone(), &c).await?;
    let t = target(pg::TENANT, "atomic", "lost-rollback")?;
    let keys = ResourceSet::new(t.scope().tenant(), ["business"])?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let (resume, wait) = tokio::sync::oneshot::channel();
    let attempt = store.wake_with(&t, &keys, &c, (), move |_, tx| {
        Box::pin(async move {
            business(tx, "lost-rollback").await?;
            let pid = tx
                .with_connection(|conn| {
                    Box::pin(
                        sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()").fetch_one(conn),
                    )
                })
                .await?;
            sender.send(pid).map_err(|_| PgOperationError::rejected())?;
            wait.await.map_err(|_| PgOperationError::rejected())?;
            Err::<(), _>(PgOperationError::rejected())
        })
    });
    let stopped = async {
        let pid = receiver.await?;
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
            .bind(pid)
            .fetch_one(&db.admin)
            .await?;
        anyhow::ensure!(terminated, "fixture writer still alive");
        resume
            .send(())
            .map_err(|_| anyhow::anyhow!("writer left before disconnect"))?;
        anyhow::Ok(pid)
    };
    let (outcome, pid) = tokio::join!(attempt, stopped);
    let pid = pid?;
    assert!(matches!(outcome,Err(e) if e.kind()==ErrorKind::RollbackFailed));
    barrier::wait_retired(&db.admin, pid).await?;
    assert_eq!(durable(db, "lost-rollback").await?, (0, 0, 0));
    let replacement = store
        .local_tx(t.scope(), &c, |tx| {
            Box::pin(async move {
                tx.with_connection(|conn| {
                    Box::pin(
                        sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()").fetch_one(conn),
                    )
                })
                .await
            })
        })
        .await?;
    assert_ne!(replacement, pid);
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn admitted_pool_rechecks_database_oid_and_installation_before_the_callback()
-> anyhow::Result<()> {
    pg::prove(&[SCHEMA], database_identity).await
}

async fn database_identity(db: &pg::Database) -> anyhow::Result<()> {
    use sqlx::postgres::PgPoolOptions;
    let budget = Budget::default();
    let c = budget.control();
    let options = db.writer.connect_options().as_ref().clone();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await?;
    let store = PgStore::new(pool.clone(), &c).await?;
    let installed = install_alternate(db).await?;
    reconnect(&pool, options.clone().database("alternate")).await?;
    let actual: (String, String) = sqlx::query_as(
        "SELECT current_database(),obj_description('rss_reconcile'::regnamespace,'pg_namespace')",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(actual, ("alternate".into(), installed));
    let t = target(pg::TENANT, "identity", "target")?;
    rejected_identity(&store, t.scope(), &c).await?;
    reconnect(&pool, options).await?;
    sqlx::query("DO $$ BEGIN EXECUTE format('COMMENT ON SCHEMA rss_reconcile IS %L', 'rss-reconcile-postgres:1:' || gen_random_uuid()::text); END $$")
        .execute(&db.admin)
        .await?;
    let actual: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await?;
    assert_eq!(actual, db.tls.params().database);
    rejected_identity(&store, t.scope(), &c).await?;
    pool.close().await;
    Ok(())
}

async fn rejected_identity(
    store: &PgStore,
    scope: &rss_reconcile::Scope,
    c: &rss_reconcile::Control<'_, Clock>,
) -> anyhow::Result<()> {
    let mut entered = false;
    let result = store
        .local_tx(scope, c, |_| {
            entered = true;
            Box::pin(async { Ok(()) })
        })
        .await;
    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::StorageContract));
    assert!(!entered);
    Ok(())
}

async fn install_alternate(db: &pg::Database) -> anyhow::Result<String> {
    use sqlx::{Connection, PgConnection};
    let marker = "SELECT obj_description('rss_reconcile'::regnamespace, 'pg_namespace')";
    let installed: String = sqlx::query_scalar(marker).fetch_one(&db.admin).await?;
    sqlx::query("CREATE DATABASE alternate OWNER proof_owner")
        .execute(&db.admin)
        .await?;
    let mut admin = PgConnection::connect_with(
        &db.admin
            .connect_options()
            .as_ref()
            .clone()
            .database("alternate"),
    )
    .await?;
    sqlx::raw_sql("SET ROLE proof_owner")
        .execute(&mut admin)
        .await?;
    sqlx::raw_sql(SCHEMA.1).execute(&mut admin).await?;
    sqlx::raw_sql(
        "GRANT USAGE ON SCHEMA rss_reconcile TO proof_writer;
        GRANT SELECT ON ALL TABLES IN SCHEMA rss_reconcile TO proof_writer;
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_reconcile TO proof_writer",
    )
    .execute(&mut admin)
    .await?;
    // Copy the original marker so that only the database OID differs.
    let copy: String =
        sqlx::query_scalar("SELECT format('COMMENT ON SCHEMA rss_reconcile IS %L',$1::text)")
            .bind(&installed)
            .fetch_one(&mut admin)
            .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(copy))
        .execute(&mut admin)
        .await?;
    Ok(installed)
}

async fn reconnect(
    pool: &sqlx::PgPool,
    options: sqlx::postgres::PgConnectOptions,
) -> anyhow::Result<()> {
    let checkout = pool.acquire().await?;
    pool.set_connect_options(options);
    checkout.close().await?;
    Ok(())
}
