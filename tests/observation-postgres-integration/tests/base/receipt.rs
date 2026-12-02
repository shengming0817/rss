use super::*;

#[tokio::test]
async fn catalog_admission_and_sealed_receipt_with_column_grants() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA],async |db|{
        let writer=store(db).await?;
        let mut inputs=Vec::new();
        for tenant in [pg::TENANT,pg::OTHER]{
            let s=scope(tenant,"object","one")?;
            activate(&writer,&s,None).await?;
            let input=snapshot(&s,"same",0)?;
            writer.receive(&input,deadline()).await?;
            inputs.push(input);
        }
        sqlx::raw_sql("REVOKE ALL ON ALL TABLES IN SCHEMA rss_observation FROM proof_reader;
          REVOKE USAGE ON SCHEMA rss_observation FROM proof_reader").execute(&db.admin).await?;
        let pool=db.reader().await?;
        let reader=PgStore::new(pool.clone(),Clock,deadline()).await?;
        let input=&inputs[0];
        let access=read(input.scope())?;
        let id=input.batch().id();
        assert_eq!(reader.lookup(&access,id,deadline()).await.unwrap_err().kind(),ErrorKind::Unauthorized);
        sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_observation TO proof_reader;
          GRANT SELECT(tenant_id,scope,batch_id,fingerprint,received_at,decision,applicable) ON rss_observation.batches TO proof_reader").execute(&db.admin).await?;
        for input in &inputs {
            let LookupOutcome::Found(receipt)=reader.lookup(&read(input.scope())?,input.batch().id(),deadline()).await? else {anyhow::bail!("expected sealed receipt")};
            assert_eq!(receipt.fingerprint,input.fingerprint());
            let mut tx=pg::begin(&pool,&input.scope().tenant().to_string()).await?;
            let visible:Vec<Vec<u8>>=sqlx::query_scalar("SELECT fingerprint FROM rss_observation.batches").fetch_all(&mut *tx).await?;
            assert_eq!(visible,[input.fingerprint().as_slice()]);
            let denied=sqlx::query("SELECT raw FROM rss_observation.batches").execute(&mut *tx).await.unwrap_err();
            assert_eq!(denied.as_database_error().and_then(|e|e.code()).as_deref(),Some("42501"));
            tx.rollback().await?;
        }
        assert!(matches!(reader.lookup(&access,&Id::new("absent")?,deadline()).await?,LookupOutcome::NotFound));
        sqlx::query("UPDATE rss_observation.batches SET applicable=false,log_position=NULL WHERE tenant_id=$1::uuid").bind(pg::TENANT).execute(&db.admin).await?;
        assert_eq!(reader.lookup(&access,id,deadline()).await.unwrap_err().kind(),ErrorKind::Invariant);
        sqlx::query("ALTER TABLE rss_observation.batches NO FORCE ROW LEVEL SECURITY").execute(&db.admin).await?;
        assert!(matches!(PgStore::new(pool.clone(),Clock,deadline()).await,Err(e) if e.kind()==ErrorKind::Invariant));
        reader.close(deadline()).await?;
        Ok(())
    }).await
}
