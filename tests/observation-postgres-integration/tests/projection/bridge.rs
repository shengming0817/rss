use super::*;
use rss_observation_postgres::{LocalPages, PgSource, VerifiedObservation};
use rss_projection::{
    Control, DefinitionIdentity, EventWith, GenerationStart, ProjectionScope, ReplayBound,
};
use rss_projection_postgres::{
    EffectIsolation, PgEffect, PgEffectOutcome, PgOperationError, PgTransaction,
};
pub const SCHEMAS: &[(&str, &str)] = &[
    SCHEMA,
    ("rss_projection", rss_projection_postgres::MIGRATION_SQL),
];
const DEFINITION: DefinitionIdentity = DefinitionIdentity::new([42; 32]);
pub struct Facts(pub Arc<PgSource<TestClock, LocalPages>>);
impl PgEffect for Facts {
    type Item = EventWith<VerifiedObservation>;
    const ISOLATION: EffectIsolation = EffectIsolation::ReadCommitted;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        _: &ProjectionScope,
        item: &Self::Item,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        let record = self
            .0
            .resolve_in_transaction(tx, item)
            .await
            .map_err(|error| {
                let diag = error.diagnostic();
                let pos = diag.and_then(|d| d.position());
                if error.kind() == rss_projection::ErrorKind::HistoryExpired {
                    PgOperationError::history_expired(pos, error)
                } else {
                    PgOperationError::rejected(
                        diag.map_or(rss_projection::Phase::Application, |d| d.phase()),
                        None,
                        pos,
                        error,
                    )
                }
            })?;
        let id = record.record().batch().id().as_str().to_owned();
        let first = item.as_ref().position().get() == 1;
        tx.with_connection(move |conn| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.business_changes(id) VALUES($1)")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                if first {
                    sqlx::query("SELECT pg_advisory_xact_lock(3466)")
                        .execute(conn)
                        .await?;
                }
                Ok(())
            })
        })
        .await?;
        Ok(PgEffectOutcome::Applied)
    }
}
pub struct Bridge {
    pub source: Arc<PgSource<TestClock, LocalPages>>,
    pub projection: rss_projection_postgres::PgStore,
    pub scope: ProjectionScope,
}
impl Bridge {
    pub async fn open(pool: sqlx::PgPool, control: &Control<'_, Budget>) -> anyhow::Result<Self> {
        let obs = Arc::new(PgStore::new(pool.clone(), TestClock, deadline()).await?);
        let source = Arc::new(source(obs, pg::TENANT, Batch::MAX_ENCODED_BYTES)?.into_local());
        let scope = ProjectionScope::new(source.scope().clone(), "observation", "v1")?;
        let projection = rss_projection_postgres::PgStore::new(pool, control).await?;
        Ok(Self {
            source,
            scope,
            projection,
        })
    }
    pub async fn initialize(&self, c: &Control<'_, Budget>) -> anyhow::Result<()> {
        self.projection
            .initialize(
                &self.scope,
                &DEFINITION,
                GenerationStart::beginning(),
                ReplayBound::Live,
                c,
            )
            .await?;
        Ok(())
    }
    pub async fn session(
        &self,
        c: &Control<'_, Budget>,
    ) -> anyhow::Result<rss_projection_postgres::PgProjection<Facts>> {
        Ok(self.projection.projection(
            self.projection
                .takeover(&self.scope, &DEFINITION, c)
                .await?,
            Facts(self.source.clone()),
        )?)
    }
}
pub async fn replay(pool: sqlx::PgPool) -> anyhow::Result<rss_projection::Report> {
    let timer = Budget::default();
    let c = timer.control();
    let bridge = Bridge::open(pool, &c).await?;
    let session = bridge.session(&c).await?;
    Ok(rss_projection::run_batched(
        &*bridge.source,
        &session,
        &c,
        rss_projection::RunLimit::new(page(2)?, 2)?,
    )
    .await
    .into_result()?)
}
