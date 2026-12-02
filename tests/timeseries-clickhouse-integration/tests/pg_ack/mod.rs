use super::*;

async fn waiting(pool: &PgPool, query: &str) -> anyhow::Result<i32> {
    tokio::time::timeout(Duration::from_secs(12),async {
        loop {
            let pid:Option<i32>=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE wait_event='SyncRep' AND query LIKE $1 LIMIT 1").bind(query).fetch_optional(pool).await?;
            if let Some(pid)=pid {return anyhow::Ok(pid);}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await?
}

async fn wal_probe(pool: &PgPool) -> anyhow::Result<()> {
    loop {
        sqlx::query("INSERT INTO public.ack_probe VALUES(1)")
            .execute(pool)
            .await?;
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn local_publication_survives_loss_of_final_commit_ack() -> anyhow::Result<()> {
    prove("ch-final-ack", async |f| {
        let d = definition(TENANT)?;
        f.register(&d).await?;
        let b = stream_batch(&d, "source", "settled", 1)?;
        // Only the final watermark update switches this session from local commit to SyncRep.
        sqlx::raw_sql("CREATE TABLE public.ack_probe(n int); CREATE FUNCTION public.wait_final() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM set_config('synchronous_commit','on',true); RETURN NEW; END $$; CREATE TRIGGER wait_final AFTER UPDATE OF published ON rss_ts_ch.namespaces FOR EACH ROW WHEN (NEW.published > OLD.published) EXECUTE FUNCTION public.wait_final()").execute(&f.admin).await?;
        let local = PgPoolOptions::new()
            .max_connections(3)
            .after_connect(|c, _| {
                Box::pin(async move {
                    sqlx::query("SET synchronous_commit=local")
                        .execute(c)
                        .await?;
                    Ok(())
                })
            })
            .connect_with((*f.pool.connect_options()).clone())
            .await?;
        let writer = open(f.ch.endpoint(), f.ch.ca_pem(), local, limits()?).await?;
        sqlx::query("ALTER SYSTEM SET synchronous_standby_names='absent_fixture_standby'")
            .execute(&f.admin)
            .await?;
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&f.admin)
            .await?;
        let fault = async {
            waiting(&f.admin, "INSERT INTO public.ack_probe%").await?;
            let stop = async {
                let pid = waiting(&f.admin, "COMMIT%").await?;
                let stopped: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,5000)")
                    .bind(pid)
                    .fetch_one(&f.admin)
                    .await?;
                anyhow::ensure!(stopped, "final publisher did not terminate");
                anyhow::Ok(())
            };
            let (result, ()) = tokio::try_join!(write(&writer, b.clone()), stop)?;
            anyhow::Ok(result)
        };
        let result = tokio::select! {r=wal_probe(&f.admin)=>Err(anyhow::anyhow!("replication probe stopped: {r:?}")),r=fault=>r};
        sqlx::query("ALTER SYSTEM RESET synchronous_standby_names")
            .execute(&f.admin)
            .await?;
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&f.admin)
            .await?;
        assert!(matches!(result?, Outcome::Unknown));
        let reopened = f.reopen().await?;
        let q = authorized_receipt(&b)?;
        let Lookup::Found(receipt) = reopened.receipt(&q, deadline()?).await? else {
            anyhow::bail!("published receipt missing")
        };
        let Outcome::Replay(replay) = write(&reopened, b).await? else {
            anyhow::bail!("lost publication")
        };
        same_receipt(&receipt, &replay);
        assert_eq!(f.read(&d).await?.rows.len(), 1);
        Ok(())
    })
    .await
}
