use super::support::*;
use anyhow::Context as _;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Default)]
struct ObservedWrite(Arc<AtomicBool>);
impl PgEffect for ObservedWrite {
    type Item = Event;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        scope: &ProjectionScope,
        event: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        self.0.store(true, Ordering::SeqCst);
        Write.apply(tx, scope, event).await
    }
}

#[tokio::test]
async fn definition_epoch_and_expected_position_each_fence_writes() -> anyhow::Result<()> {
    prove(async |db, f| {
        let c = f.control();
        let first = f.event(0, "old")?;
        let effect = ObservedWrite::default();
        let original = f.worker(effect.clone()).await?;
        let wrong = DefinitionIdentity::new([8; 32]);
        let Err(error) = f.store.takeover(&f.scope, &wrong, &c).await else {
            anyhow::bail!("different definition acquired a claim")
        };
        assert_eq!(error.kind(), ErrorKind::Conflict);
        assert_eq!(
            original.execute(None, &first, &c).await?,
            ApplyOutcome::Applied
        );
        assert!(effect.0.swap(false, Ordering::SeqCst));
        let current = f.worker(effect.clone()).await?;
        let next = f.event(1, "new")?;
        for (exec, expected) in [(&original, Some(first.position())), (&current, None)] {
            assert_eq!(
                exec.execute(expected, &next, &c)
                    .await
                    .err()
                    .context("stale writer succeeded")?
                    .kind(),
                ErrorKind::Fenced
            );
            assert!(
                !effect.0.load(Ordering::SeqCst),
                "fenced request entered application SQL"
            );
            f.receipt("new", Some(first.position()), false).await?;
            durable(&db.admin, Some(0), &["old"], &["old"]).await?;
        }
        assert_eq!(
            current.execute(Some(first.position()), &next, &c).await?,
            ApplyOutcome::Applied
        );
        durable(&db.admin, Some(1), &["new", "old"], &["new", "old"]).await
    })
    .await
}

#[tokio::test]
async fn runtime_admission_rejects_excess_authority_and_policy_drift() -> anyhow::Result<()> {
    prove(async |db, f| {
        let c = f.control();
        for (change, restore) in [
            (
                "GRANT UPDATE(position) ON rss_projection.checkpoints TO proof_writer",
                "REVOKE UPDATE(position) ON rss_projection.checkpoints FROM proof_writer",
            ),
            (
                "GRANT proof_owner TO proof_writer WITH INHERIT FALSE, SET TRUE",
                "REVOKE proof_owner FROM proof_writer",
            ),
            (
                "CREATE POLICY extra_read ON rss_projection.receipts FOR SELECT TO proof_writer USING (true)",
                "DROP POLICY extra_read ON rss_projection.receipts",
            ),
        ] {
            sqlx::query(change).execute(&db.admin).await?;
            let error = PgStore::new(db.writer.clone(), &c).await.err()
                .with_context(|| format!("runtime admitted after {change}"))?;
            assert_eq!(error.kind(), ErrorKind::StorageContract, "{change}");
            sqlx::query(restore).execute(&db.admin).await?;
            PgStore::new(db.writer.clone(), &c).await?;
        }
        Ok(())
    }).await
}

struct Filter;
impl PgEffect for Filter {
    type Item = Event;
    async fn apply(
        &self,
        _: &mut PgTransaction<'_>,
        _: &ProjectionScope,
        _: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        Ok(PgEffectOutcome::Filtered)
    }
}

#[tokio::test]
async fn receipts_follow_generation_and_settlement_tables_enforce_tenant_visibility()
-> anyhow::Result<()> {
    use crate::pg;
    use rss_request_context::TenantId;
    prove(async |db, f| {
        let c = f.control();
        let next = ProjectionScope::new(f.scope.source().clone(), "model", "next")?;
        let other = ProjectionScope::new(SourceScope::new(TenantId::parse(pg::OTHER)?, "journal")?, "model", "gen")?;
        for neighbor in [&next, &other] {
            f.store.initialize(neighbor, &DEFINITION, GenerationStart::beginning(), ReplayBound::Live, &c).await?;
        }
        for (scope, coordinate) in [(&f.scope, 0), (&next, 1), (&other, 2)] {
            let query = ReceiptQuery::new(scope.clone(), DEFINITION, "shared")?;
            let cp = Checkpoint { position: None, bound: ReplayBound::Live };
            assert_eq!(f.store.receipt_status(&query, &c).await?, ReceiptStatus::Pending(cp));
            let event = Event::new(scope.source().clone(), Position::new(coordinate)?, "shared", vec![7])?;
            let worker = f.store.projection(f.store.takeover(scope, &DEFINITION, &c).await?, Filter)?;
            assert_eq!(worker.execute(None, &event, &c).await?, ApplyOutcome::Filtered);
            assert_eq!(f.store.receipt_status(&query, &c).await?,
                ReceiptStatus::Settled(Checkpoint { position: Some(event.position()), ..cp }));
        }
        for (tenant, expected) in [(pg::TENANT, vec![("gen",0_i64), ("next",1)]), (pg::OTHER, vec![("gen",2)])] {
            let mut tx = pg::begin(&db.writer, tenant).await?;
            // Deliberately omit tenant predicates on both reads so RLS alone determines visibility.
            let checkpoints: Vec<(String,String,i64)> = sqlx::query_as(
                "SELECT tenant_id::text,generation,position FROM rss_projection.checkpoints ORDER BY generation")
                .fetch_all(&mut *tx).await?;
            let receipts: Vec<(String,String,String)> = sqlx::query_as(
                "SELECT tenant_id::text,generation,event_id FROM rss_projection.receipts ORDER BY generation")
                .fetch_all(&mut *tx).await?;
            assert_eq!(checkpoints, expected.iter().map(|(g,p)| (tenant.to_owned(),g.to_string(),*p)).collect::<Vec<_>>());
            assert_eq!(receipts, expected.iter().map(|(g,_)| (tenant.to_owned(),g.to_string(),"shared".to_owned())).collect::<Vec<_>>());
            tx.commit().await?;
        }
        Ok(())
    }).await
}
