use super::*;
use rss_projection::{Event,PageBudget,Phase,Position,ReadPage,Source,ErrorKind as ProjectionError};

pub mod ordered {
use super::*;
#[tokio::test]
async fn ordered_prefix_respects_all_three_budgets()->anyhow::Result<()>{
    pg::prove(&[SCHEMA],async |db|{
        let store=Arc::new(store(db).await?);
        let s=scope(pg::TENANT,"pages","active")?;
        activate(&store,&s,None).await?;
        let inputs=[large_report(&s,"a",0)?,snapshot(&s,"b",1)?,large_report(&s,"c",2)?,snapshot(&s,"d",3)?];
        for input in &inputs{store.receive(input,deadline()).await?;}
        // Exactly two large bodies fit only on the second source; the first
        // source must not skip over c to take the much smaller d.
        let bytes=Batch::MAX_ENCODED_BYTES;
        let source=source(store.clone(),pg::TENANT,bytes)?;
        let time=Budget::default();
        let c=time.control();
        let read=async |after,budget|anyhow::Ok(events(source.read(source.scope(),after,budget,&c).await?)?);
        let prefix=read(None,page(4)?).await?;
        assert_eq!(prefix.iter().map(|e|e.position().get()).collect::<Vec<_>>(),[1,2]);
        let first=&prefix[0];
        let size=u32::try_from(first.payload().len())?;
        assert!(matches!(source.read(source.scope(),None,PageBudget::new(4,size-1)?,&c).await?,ReadPage::Blocked{position,required_bytes} if position==first.position() && required_bytes==size));
        assert_eq!(read(None,PageBudget::new(4,size)?).await?,prefix[..1]);
        assert_eq!(read(None,page(1)?).await?,prefix[..1]);
        let suffix=read(Some(prefix[1].position()),page(4)?).await?;
        assert_eq!(suffix.iter().map(|e|e.position().get()).collect::<Vec<_>>(),[3,4]);
        assert!(read(Some(suffix[1].position()),page(4)?).await?.is_empty());
        let exact_bytes=inputs[..3].iter().map(|b|b.batch().encode().len() as u32).sum();
        let exact=source_support::source(store,pg::TENANT,exact_bytes)?;
        assert_eq!(events(exact.read(exact.scope(),None,page(4)?,&c).await?)?.len(),3);
        for (event,input) in prefix.iter().chain(&suffix).zip(&inputs) {
            let record=source.resolve(event,&c).await?;
            assert_eq!(record.record().batch(),input.batch());
        }
        let misplaced=Event::new(source.scope().clone(),Position::new(2)?,first.id(),first.payload().to_vec())?;
        let error=source.resolve(&misplaced,&c).await.unwrap_err();
        assert_eq!(error.kind(),ProjectionError::InvalidInput);
        assert_eq!(error.diagnostic().and_then(|d|d.position()),Some(misplaced.position()));
        let foreign=source_support::source(Arc::new(support::store(db).await?),pg::OTHER,bytes)?;
        assert_eq!(foreign.resolve(first,&c).await.unwrap_err().kind(),ProjectionError::ScopeMismatch);
        sqlx::query("UPDATE rss_observation.batches SET raw=decode('00','hex') WHERE log_position=2").execute(&db.admin).await?;
        let err=source.read(source.scope(),None,page(4)?,&c).await.err().ok_or_else(||anyhow::anyhow!("accepted corrupt report"))?;
        assert_eq!(err.kind(),ProjectionError::StorageContract);
        assert_eq!(err.diagnostic().map(|d|(d.phase(),d.position())),Some((Phase::Restore,Some(prefix[1].position()))));
        Ok(())
    }).await
}
}
pub mod released {
use super::*;
#[tokio::test]
async fn released_position_invalidates_cursor_but_kept_reference_remains_resolvable()->anyhow::Result<()>{
    pg::prove(&[SCHEMA],async |db|{
        let store=Arc::new(store(db).await?);
        let live=scope(pg::TENANT,"live","one")?;
        let old=scope(pg::TENANT,"old","one")?;
        for s in [&live,&old]{activate(&store,s,None).await?;}
        for (s,id,seq) in [(&live,"first",1),(&old,"second",1),(&live,"third",2)]{
            store.receive(&snapshot(s,id,seq)?,deadline()).await?;
        }
        let source=source(store.clone(),pg::TENANT,Batch::MAX_ENCODED_BYTES)?;
        let time=Budget::default();
        let c=time.control();
        let all=events(source.read(source.scope(),None,page(3)?,&c).await?)?;
        assert_eq!(all.len(),3);
        retire(&store,&old,1).await?;
        let maint=maintenance(db).await?;
        let cutoff=eligible(db).await?;
        let released=maint.reclaim(grant(&old,cutoff,2)?,ScanWindow::new(None,1)?,deadline()).await?;
        assert_eq!(released.reclaimed,1);
        let floor=all[1].position();
        let bounds=source.bounds(&c).await?;
        assert_eq!((bounds.expired_through,bounds.high_water),(Some(floor),Some(all[2].position())));
        let err=source.read(source.scope(),Some(all[0].position()),page(3)?,&c).await.err().ok_or_else(||anyhow::anyhow!("stale cursor accepted"))?;
        assert_eq!(err.kind(),ProjectionError::HistoryExpired);
        assert_eq!(err.diagnostic().and_then(|d|d.position()),Some(floor));
        assert_eq!(events(source.read(source.scope(),Some(floor),page(3)?,&c).await?)?,all[2..]);
        assert_eq!(source.resolve(&all[0],&c).await?.record().batch().id().as_str(),"first");
        assert_eq!(source.resolve(&all[1],&c).await.unwrap_err().kind(),ProjectionError::HistoryExpired);
        let id=Id::new("second")?;
        let LookupOutcome::Expired(fingerprint)=store.lookup(&read(&old)?,&id,deadline()).await? else {anyhow::bail!("missing expired header")};
        assert_eq!(rss_observation_postgres::reference_event(source.scope(),floor,&old,&id,fingerprint)?,all[1]);
        maint.close(deadline()).await?;
        Ok(())
    }).await
}
}
