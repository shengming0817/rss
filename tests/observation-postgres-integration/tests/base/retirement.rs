use super::*;
#[tokio::test]
async fn retirement_waits_for_last_receive_and_fences_the_epoch() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], async |db| {
        let store = store(db).await?;
        let s = scope(pg::TENANT, "retirement", "old")?;
        activate(&store, &s, None).await?;
        store
            .receive(&snapshot(&s, "initial", 0)?, deadline())
            .await?;
        let last = snapshot(&s, "last", 1)?;
        let mut gate = db.admin.begin().await?;
        sqlx::query("SELECT 1 FROM rss_observation.journals FOR UPDATE")
            .execute(&mut *gate)
            .await?;
        let pid = barrier::pid(&mut gate).await?;
        let queued = async {
            let writer = barrier::waiting(&db.admin, pid, None).await?;
            let release = async {
                barrier::waiting(&db.admin, writer, None).await?;
                gate.rollback().await?;
                anyhow::Ok(())
            };
            tokio::try_join!(async { anyhow::Ok(retire(&store, &s, 1).await?) }, release)?;
            anyhow::Ok(())
        };
        tokio::try_join!(
            async { anyhow::Ok(store.receive(&last, deadline()).await?) },
            queued
        )?;
        assert_eq!(
            retire(&store, &s, 2).await.unwrap_err().kind(),
            ErrorKind::LifecycleConflict
        );
        assert_eq!(activate(&store, &s, None).await?, 1);
        assert_eq!(
            store
                .receive(&snapshot(&s, "late", 2)?, deadline())
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::StaleEpoch
        );
        assert!(matches!(
            store.receive(&last, deadline()).await?,
            ReceiveOutcome::Replay(_)
        ));
        let next = scope(pg::TENANT, "retirement", "new")?;
        assert_eq!(activate(&store, &next, Some(1)).await?, 2);
        retire(&store, &s, 1).await?;
        store
            .receive(&snapshot(&next, "new", 0)?, deadline())
            .await?;
        assert_eq!(
            pg::count(
                &db.admin,
                "SELECT last_position FROM rss_observation.journals"
            )
            .await?,
            3
        );
        Ok(())
    })
    .await
}
#[tokio::test]
async fn maintenance_counts_candidates_and_resumes_after_an_interrupted_page() -> anyhow::Result<()>
{
    pg::prove(&[SCHEMA],async |db|{
        let store=store(db).await?;
        let s=scope(pg::TENANT,"windows","old")?;
        activate(&store,&s,None).await?;
        let input=snapshot(&s,"retained",1152)?;
        let received=store.receive(&input,deadline()).await?.record().received_at();
        // Already released identity headers still consume window slots.
        sqlx::query("INSERT INTO rss_observation.batches(tenant_id,scope,batch_id,sequence,fingerprint,received_at,applicable)
          SELECT $1::uuid,$2,n::text,n,sha256(convert_to(n::text,'utf8')),1,false FROM generate_series(0,1151) n")
            .bind(pg::TENANT).bind(s.encode()?).execute(&db.admin).await?;
        let maintenance=maintenance(db).await?;
        let window=ScanWindow::new(None,64)?;
        let cutoff=eligible(db).await?;
        assert_eq!(maintenance.reclaim(grant(&s,cutoff,1)?,window,deadline()).await.unwrap_err().kind(),ErrorKind::LifecycleConflict);
        retire(&store,&s,1).await?;
        let denied=rss_observation_postgres::PgMaintenance::new(db.writer.clone(),Clock,deadline()).await?;
        assert_eq!(denied.reclaim(grant(&s,cutoff,1)?,window,deadline()).await.unwrap_err().kind(),ErrorKind::Unauthorized);
        let reader=db.reader().await?;
        for invalid in [0,1025]{
            let mut tx=pg::begin(&reader,pg::TENANT).await?;
            let err=sqlx::query("SELECT * FROM rss_observation.reclaim($1,$2,1,NULL,$3)").bind(s.encode()?).bind(cutoff).bind(invalid).execute(&mut *tx).await.unwrap_err();
            assert_eq!(err.as_database_error().and_then(|e|e.code()).as_deref(),Some("OB005"));
            tx.rollback().await?;
        }
        reader.close().await;
        let mut after=None;
        for (limit,last) in [(64,63),(65,128)]{
            let page=maintenance.reclaim(grant(&s,cutoff,1)?,ScanWindow::new(after,limit)?,deadline()).await?;
            assert_eq!((page.scanned,page.reclaimed,page.last_examined,page.finished),(u32::from(limit),0,Some(last),false));
            after=page.last_examined;
        }
        let w=ScanWindow::new(after,1024)?;
        for (age,through) in [(i64::try_from(received)?+1,1),(cutoff,0)]{
            let page=maintenance.reclaim(grant(&s,age,through)?,w,deadline()).await?;
            assert_eq!((page.scanned,page.reclaimed,page.released_bytes),(1024,0,0));
        }
        let mut lock=db.admin.begin().await?;
        sqlx::query("SELECT 1 FROM rss_observation.journals FOR UPDATE").execute(&mut *lock).await?;
        let pid=barrier::pid(&mut lock).await?;
        let cancel=async {
            let worker=barrier::waiting(&db.admin,pid,None).await?;
            assert!(matches!(store.lookup(&read(&s)?,input.batch().id(),deadline()).await?,LookupOutcome::Found(_)));
            anyhow::ensure!(sqlx::query_scalar::<_,bool>("SELECT pg_cancel_backend($1)").bind(worker).fetch_one(&db.admin).await?);
            anyhow::Ok(())
        };
        let auth=grant(&s,cutoff,1)?;
        let (out,())=tokio::try_join!(async{anyhow::Ok(maintenance.reclaim(auth,w,deadline()).await)},cancel)?;
        assert_eq!(out.unwrap_err().kind(),ErrorKind::Deadline);
        lock.rollback().await?;
        assert_eq!(pg::count(&db.admin,"SELECT expired_through FROM rss_observation.journals").await?,0);
        let page=maintenance.reclaim(grant(&s,cutoff,1)?,w,deadline()).await?;
        assert_eq!((page.scanned,page.reclaimed,page.released_bytes,page.last_examined,page.finished),(1024,1,input.batch().encode().len() as u64,Some(1152),false));
        let retry=maintenance.reclaim(grant(&s,cutoff,1)?,w,deadline()).await?;
        assert_eq!((retry.scanned,retry.reclaimed,retry.released_bytes),(1024,0,0));
        let tail=maintenance.reclaim(grant(&s,cutoff,1)?,ScanWindow::new(page.last_examined,1)?,deadline()).await?;
        assert_eq!((tail.scanned,tail.finished),(0,true));
        assert!(matches!(store.lookup(&read(&s)?,input.batch().id(),deadline()).await?,LookupOutcome::Expired(fp) if fp==input.fingerprint()));
        assert_eq!(store.receive(&input,deadline()).await.unwrap_err().kind(),ErrorKind::HistoryExpired);
        let changed=report(&s,"retained",1152,Body::Partial(vec![]))?;
        assert_eq!(store.receive(&changed,deadline()).await.unwrap_err().kind(),ErrorKind::Conflict);
        maintenance.close(deadline()).await?;
        Ok(())
    }).await
}
