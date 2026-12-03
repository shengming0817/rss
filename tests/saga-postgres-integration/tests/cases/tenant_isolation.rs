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
        let pool = db.login.pool_with_connections(1).await?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&pool).await?;
        let worker = Executor::new(
            rss_saga_postgres::PgStore::new(pool.clone(), &c).await?,
            protection()?,
            registry(d.clone(), Arc::new(Effects::default()), false)?,
            read_budget()?,
        );
        for s in [a, b] {
            register(worker.store(), s, &d, &run).await?;
            ensure!(worker.run(s, 1, &c).await?.head().status() == Status::Succeeded);
            let visible: (i32,i64,i64,i64) = sqlx::query_as("SELECT pg_backend_pid(),
                (SELECT count(*) FROM rss_saga.definitions),(SELECT count(*) FROM rss_saga.instances),
                (SELECT count(*) FROM rss_saga.journal)").fetch_one(&pool).await?;
            ensure!(visible == (pid,0,0,0), "unscoped connection after tenant run: {visible:?}");
        }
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
        sqlx::raw_sql("CREATE ROLE saga_writer NOLOGIN;
            GRANT UPDATE (revision) ON rss_saga.instances TO saga_writer;
            GRANT saga_writer TO saga_runtime WITH INHERIT FALSE, SET TRUE;").execute(&db.admin).await?;
        let reachable: (bool,bool) = sqlx::query_as("SELECT has_column_privilege(current_user, 'rss_saga.instances','revision','UPDATE'), pg_has_role(current_user,'saga_writer','SET')").fetch_one(&pool).await?;
        ensure!(reachable==(false,true), "fixture role exposure: {reachable:?}");
        let rejected = store(db,&run).await.err().context("admitted role with direct write privilege")?;
        let error = rejected.downcast_ref::<rss_saga::Error>().context("missing storage diagnostic")?;
        ensure!(error.kind() == rss_saga::ErrorKind::StorageContract && error.diagnostic().map(|d|d.phase()) == Some(rss_saga::DiagnosticPhase::Probe), "admission error: {error:?}");
        Ok(())
    })
    .await
}
