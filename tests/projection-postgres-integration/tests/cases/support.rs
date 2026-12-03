use crate::pg;
use anyhow::ensure;
pub(crate) use rss_projection::{
    ApplyOutcome, BatchExecution, Checkpoint, Control, DefinitionIdentity, ErrorKind, Event,
    Execution, GenerationStart, Phase, Position, ProjectionScope, ReceiptQuery, ReceiptStatus,
    ReplayBound, Source, SourceScope, Timer,
};
pub(crate) use rss_projection_postgres::{
    PgEffect, PgEffectOutcome, PgOperationError, PgProjection, PgStore, PgTransaction,
};
use rss_request_context::TenantId;
use sqlx::PgPool;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const DEFINITION: DefinitionIdentity = DefinitionIdentity::new([7; 32]);
pub struct Clock(tokio::time::Instant);
impl Timer for Clock {
    #[allow(
        clippy::disallowed_methods,
        reason = "fixture implements the monotonic clock"
    )]
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
    async fn sleep_until(&self, deadline: Duration) {
        tokio::time::sleep_until(self.0 + deadline).await
    }
}
pub struct Context {
    clock: Clock,
    cancel: CancellationToken,
}
impl Context {
    #[allow(clippy::disallowed_methods, reason = "fixture owns the timer origin")]
    pub fn new() -> Self {
        Self {
            clock: Clock(tokio::time::Instant::now()),
            cancel: CancellationToken::new(),
        }
    }
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
    pub fn control(&self) -> Control<'_, Clock> {
        Control::new(&self.clock, Duration::from_secs(35), &self.cancel)
    }
}
pub struct Fixture {
    pub ctx: Context,
    pub store: PgStore,
    pub scope: ProjectionScope,
}
pub async fn prove(
    run: impl AsyncFnOnce(&pg::Database, &Fixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    prove_start(GenerationStart::beginning(), ReplayBound::Live, run).await
}
pub async fn prove_start(
    start: GenerationStart,
    bound: ReplayBound,
    run: impl AsyncFnOnce(&pg::Database, &Fixture) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    pg::prove_with(
        &[("rss_projection", rss_projection_postgres::MIGRATION_SQL)],
        async |db| {
            let ctx = Context::new();
            let store = PgStore::new(db.writer.clone(), &ctx.control()).await?;
            let scope = scope()?;
            store
                .initialize(&scope, &DEFINITION, start, bound, &ctx.control())
                .await?;
            Ok(Fixture { ctx, store, scope })
        },
        run,
        async |_| (),
    )
    .await
}
pub fn scope() -> anyhow::Result<ProjectionScope> {
    Ok(ProjectionScope::new(
        SourceScope::new(TenantId::parse(pg::TENANT)?, "journal")?,
        "model",
        "gen",
    )?)
}
impl Fixture {
    pub fn now(&self) -> Duration {
        self.ctx.clock.now()
    }
    pub fn control(&self) -> Control<'_, Clock> {
        self.ctx.control()
    }
    pub async fn worker<H: PgEffect + 'static>(
        &self,
        effect: H,
    ) -> anyhow::Result<PgProjection<H>> {
        Ok(self.store.projection(
            self.store
                .takeover(&self.scope, &DEFINITION, &self.control())
                .await?,
            effect,
        )?)
    }
    pub fn event(&self, position: u64, id: &str) -> anyhow::Result<Event> {
        Ok(Event::new(
            self.scope.source().clone(),
            Position::new(position)?,
            id,
            id.as_bytes().to_vec(),
        )?)
    }
    pub async fn receipt(
        &self,
        id: &str,
        position: Option<Position>,
        settled: bool,
    ) -> anyhow::Result<()> {
        let actual = self
            .store
            .receipt_status(
                &ReceiptQuery::new(self.scope.clone(), DEFINITION, id)?,
                &self.control(),
            )
            .await?;
        let checkpoint = Checkpoint {
            position,
            bound: ReplayBound::Live,
        };
        let expected = if settled {
            ReceiptStatus::Settled(checkpoint)
        } else {
            ReceiptStatus::Pending(checkpoint)
        };
        ensure!(
            actual == expected,
            "receipt {id}: expected {expected:?}, got {actual:?}"
        );
        Ok(())
    }
}
// Each test owns one database. Inspect all three durable sets in one SQL snapshot so
// a leaked write in any scope, or a partial settlement, is visible.
pub async fn durable(
    pool: &PgPool,
    position: Option<i64>,
    receipts: &[&str],
    effects: &[&str],
) -> anyhow::Result<()> {
    let sql =
        "SELECT position, ARRAY(SELECT event_id FROM rss_projection.receipts ORDER BY event_id),
        ARRAY(SELECT id FROM public.business_changes ORDER BY id) FROM rss_projection.checkpoints
        WHERE (tenant_id,source_id,projection_id,generation)=($1::uuid,'journal','model','gen')
          AND (SELECT count(*) FROM rss_projection.checkpoints)=1";
    let actual: (Option<i64>, Vec<String>, Vec<String>) =
        sqlx::query_as(sql).bind(pg::TENANT).fetch_one(pool).await?;
    ensure!(
        actual.0 == position && actual.1 == receipts && actual.2 == effects,
        "durable state {actual:?}, expected {position:?}, {receipts:?}, {effects:?}"
    );
    Ok(())
}
pub struct Write;
impl PgEffect for Write {
    type Item = Event;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        _: &ProjectionScope,
        event: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        let id = event.id().to_owned();
        tx.with_connection(move |conn| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.business_changes(id) VALUES ($1)")
                    .bind(id)
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await?;
        Ok(PgEffectOutcome::Applied)
    }
}
pub fn rejected(event: &Event) -> PgOperationError {
    PgOperationError::rejected(
        Phase::Application,
        None,
        Some(event.position()),
        ErrorKind::Rejected,
    )
}
