use super::*;
use anyhow::{Context, ensure};

#[tokio::test]
async fn concurrent_identity_and_commit_without_visible_evidence() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], concurrent_receive).await
}

async fn concurrent_receive(db: &pg::Database) -> anyhow::Result<()> {
    let store = store(db).await?;
    let s = scope(pg::TENANT, "receive", "one")?;
    activate(&store, &s, None).await?;
    let input = snapshot(&s, "same", 1)?;
    contend(db, &store, &input).await?;
    let changed = report(&s, "same", 1, Body::Partial(Vec::new()))?;
    assert_eq!(
        store
            .receive(&changed, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::Conflict
    );

    missing_receipt_after_interrupted_commit(db, &store, &s).await
}
async fn contend(
    db: &pg::Database,
    store: &PgStore<TestClock>,
    input: &VerifiedBatch,
) -> anyhow::Result<()> {
    let mut lock = pg::begin(&db.admin, pg::TENANT).await?;
    sqlx::query("SELECT 1 FROM rss_observation.streams FOR UPDATE")
        .execute(&mut *lock)
        .await?;
    let pid = barrier::pid(&mut lock).await?;
    let release = async {
        let first = barrier::waiting(&db.admin, pid, None).await?;
        // Contenders queue behind either the tuple owner or the transaction owner.
        loop {
            let waiting:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='proof_writer' AND wait_event_type='Lock' AND ($1=ANY(pg_blocking_pids(pid)) OR $2=ANY(pg_blocking_pids(pid)))").bind(pid).bind(first).fetch_one(&db.admin).await?;
            if waiting == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        lock.rollback().await?;
        anyhow::Ok(())
    };
    let ((a, b), ()) = tokio::try_join!(
        async {
            anyhow::Ok(tokio::try_join!(
                store.receive(input, deadline()),
                store.receive(input, deadline())
            )?)
        },
        release
    )?;
    assert!(matches!(
        (&a, &b),
        (ReceiveOutcome::Accepted(_), ReceiveOutcome::Replay(_))
            | (ReceiveOutcome::Replay(_), ReceiveOutcome::Accepted(_))
    ));
    assert_eq!(a.record().received_at(), b.record().received_at());
    assert_eq!(a.record().decision(), b.record().decision());
    Ok(())
}
async fn missing_receipt_after_interrupted_commit(
    db: &pg::Database,
    store: &PgStore<TestClock>,
    s: &Scope,
) -> anyhow::Result<()> {
    // Terminate a COMMIT still inside its deferred trigger. The client cannot
    // acknowledge settlement and the fresh scoped read has no matching batch.
    let (gate, gate_pid) = block_commit(db).await?;
    let next = snapshot(s, "next", 2)?;
    let interrupt = async {
        let target = barrier::waiting(&db.admin, gate_pid, Some("COMMIT")).await?;
        terminate(&db.admin, target).await
    };
    let (result, ()) = tokio::try_join!(
        async { anyhow::Ok(store.receive(&next, deadline()).await) },
        interrupt
    )?;
    assert_eq!(
        result
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::CommitUnknown
    );
    assert!(matches!(
        store
            .lookup(&read(s)?, next.batch().id(), deadline())
            .await?,
        LookupOutcome::NotFound
    ));
    assert_eq!(store.state(&read(s)?, deadline()).await?.cursor(), Some(1));
    assert_eq!(
        pg::count(
            &db.admin,
            "SELECT last_position FROM rss_observation.journals"
        )
        .await?,
        1
    );
    gate.rollback().await?;
    assert!(matches!(
        store.receive(&next, deadline()).await?,
        ReceiveOutcome::Accepted(_)
    ));
    Ok(())
}

async fn terminate(pool: &sqlx::PgPool, pid: i32) -> anyhow::Result<()> {
    ensure!(
        sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1,5000)")
            .bind(pid)
            .fetch_one(pool)
            .await?,
        "target backend did not terminate"
    );
    Ok(())
}
async fn sync_wait(pool: &sqlx::PgPool, statement: &str, user: &str) -> anyhow::Result<i32> {
    tokio::time::timeout(Duration::from_secs(8),async {
        loop {
            if let Some(pid)=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND query=$2 AND wait_event='SyncRep'").bind(user).bind(statement).fetch_optional(pool).await?{return anyhow::Ok(pid);}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.context("missing synchronous replication wait")?
}
#[tokio::test]
async fn lost_ack_reads_back_committed_batch_on_a_new_connection() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], async |db| {
        let store = store(db).await?;
        let s = scope(pg::TENANT, "lost-ack", "one")?;
        activate(&store, &s, None).await?;
        let input = snapshot(&s, "persisted", 1)?;
        sqlx::query("CREATE TABLE public.ack_probe(n int)")
            .execute(&db.admin)
            .await?;
        sqlx::query("ALTER SYSTEM SET synchronous_standby_names='missing_fixture_standby'")
            .execute(&db.admin)
            .await?;
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&db.admin)
            .await?;
        let user: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&db.admin)
            .await?;
        let (done, mut stop) = tokio::sync::oneshot::channel();
        let probe = async {
            let mut c = db.admin.acquire().await?;
            while stop.try_recv().is_err() {
                sqlx::query("INSERT INTO public.ack_probe VALUES (1)")
                    .execute(&mut *c)
                    .await?;
            }
            anyhow::Ok(())
        };
        let fault = async {
            sync_wait(&db.admin, "INSERT INTO public.ack_probe VALUES (1)", &user).await?;
            let interrupt = async {
                let pid = sync_wait(&db.admin, "COMMIT", "proof_writer").await?;
                terminate(&db.admin, pid).await?;
                done.send(())
                    .map_err(|_| anyhow::anyhow!("probe exited early"))?;
                sqlx::query("ALTER SYSTEM RESET synchronous_standby_names")
                    .execute(&db.admin)
                    .await?;
                sqlx::query("SELECT pg_reload_conf()")
                    .execute(&db.admin)
                    .await?;
                anyhow::Ok(())
            };
            let (record, ()) = tokio::try_join!(
                async { anyhow::Ok(store.receive(&input, deadline()).await?) },
                interrupt
            )?;
            anyhow::Ok(record)
        };
        let ((), out) = tokio::try_join!(probe, fault)?;
        assert!(matches!(out, ReceiveOutcome::Replay(_)));
        let LookupOutcome::Found(receipt) = store
            .lookup(&read(&s)?, input.batch().id(), deadline())
            .await?
        else {
            anyhow::bail!("missing committed receipt")
        };
        assert_eq!(receipt.fingerprint, input.fingerprint());
        assert_eq!(receipt.received_at, out.record().received_at());
        assert_eq!(&receipt.decision, out.record().decision());
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT last_position FROM rss_observation.journals"
            )
            .await?,
            1
        );
        store
            .receive(&snapshot(&s, "later", 2)?, deadline())
            .await?;
        let replay = store.receive(&input, deadline()).await?;
        assert!(matches!(replay, ReceiveOutcome::Replay(_)));
        assert_eq!(replay.record().decision(), &receipt.decision);
        assert_eq!(store.state(&read(&s)?, deadline()).await?.cursor(), Some(2));
        Ok(())
    })
    .await
}

async fn block_commit(
    db: &pg::Database,
) -> anyhow::Result<(sqlx::Transaction<'static, sqlx::Postgres>, i32)> {
    sqlx::raw_sql("CREATE FUNCTION public.hold_batch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(3466); RETURN NEW; END $$;
          CREATE CONSTRAINT TRIGGER wait_batch AFTER INSERT ON rss_observation.batches DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.hold_batch()").execute(&db.admin).await?;
    let mut gate = db.admin.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(3466)")
        .execute(&mut *gate)
        .await?;
    let gate_pid = barrier::pid(&mut gate).await?;
    Ok((gate, gate_pid))
}
