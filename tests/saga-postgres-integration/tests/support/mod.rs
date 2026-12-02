use crate::core_fixture::{Clock, Crypto, history_capacity, protection, read_budget};
use crate::pg::{Database, TENANT};
use anyhow::{Result, ensure};
use rss_request_context::TenantId;
use rss_saga::*;
use rss_saga_postgres::PgStore;
use std::{sync::Arc, time::Duration};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

pub struct Run {
    clock: Clock,
    cancel: CancellationToken,
}
impl Run {
    pub fn new() -> Self {
        Self {
            clock: Clock::new(),
            cancel: CancellationToken::new(),
        }
    }
    pub fn control(&self) -> Control<'_, Clock> {
        Control::new(&self.clock, Duration::from_secs(180), &self.cancel)
    }
}
impl Default for Run {
    fn default() -> Self {
        Self::new()
    }
}
pub fn scope() -> Result<Scope> {
    Ok(Scope::new(TenantId::parse(TENANT)?, uuid::Uuid::new_v4()))
}
pub async fn store(db: &Database, run: &Run) -> Result<PgStore> {
    Ok(PgStore::new(db.login.pool().await?, &run.control()).await?)
}
type SingleStep<R> = (Executor<PgStore, Crypto>, Completion<R>);
pub fn single<S: Step>(store: PgStore, d: &Definition, step: S) -> Result<SingleStep<S::Receipt>> {
    let (builder, witness) = DefinitionBuilder::new(d.clone())?.last_step(step)?;
    Ok((
        Executor::new(
            store,
            protection()?,
            Registry::builder().register(builder)?.finish(),
            read_budget()?,
        ),
        witness,
    ))
}
#[derive(Default, Clone)]
pub struct PausedStep {
    pub entered: Arc<Notify>,
    pub finish: Arc<Notify>,
}
impl Step for PausedStep {
    type Receipt = String;
    fn name(&self) -> &str {
        "one"
    }
    fn receipt_schema(&self) -> &str {
        "receipt.v1"
    }
    async fn execute(&self, _: EffectContext) -> EffectOutcome<String> {
        self.entered.notify_one();
        self.finish.notified().await;
        EffectOutcome::Applied("original receipt".into())
    }
    async fn probe(&self, _: EffectContext) -> ProbeOutcome<String> {
        ProbeOutcome::Unknown
    }
    async fn compensate(&self, _: EffectContext, _: String) -> EffectOutcome<()> {
        EffectOutcome::Unknown
    }
    async fn probe_compensation(&self, _: EffectContext, _: String) -> ProbeOutcome<()> {
        ProbeOutcome::Unknown
    }
}
pub async fn history(db: &Database, s: Scope) -> Result<Vec<(i64, String, i64, Vec<u8>, bool)>> {
    Ok(sqlx::query_as(
        "SELECT seq, kind, attempt, effect_key, protected IS NOT NULL FROM rss_saga.journal
        WHERE tenant_id=$1::text::uuid AND saga_id=$2 ORDER BY seq",
    )
    .bind(s.tenant().to_string())
    .bind(s.id())
    .fetch_all(&db.admin)
    .await?)
}
pub async fn assert_forward(
    db: &Database,
    s: Scope,
    d: &Definition,
    completed: bool,
) -> Result<()> {
    let key = d.effect_key(s, 0, Phase::Forward)?.as_bytes().to_vec();
    let mut expected = vec![(0, "ForwardIntent".to_owned(), 1, key.clone(), false)];
    if completed {
        expected.push((1, "ForwardApplied".to_owned(), 1, key, true));
    }
    let actual = history(db, s).await?;
    if actual != expected {
        let shape = |rows: &[(i64, String, i64, Vec<u8>, bool)]| {
            rows.iter()
                .map(|(seq, kind, attempt, k, receipt)| {
                    (*seq, kind.clone(), *attempt, k == &expected[0].3, *receipt)
                })
                .collect::<Vec<_>>()
        };
        anyhow::bail!(
            "forward journal (seq,kind,attempt,key_matches,receipt): actual={:?}, expected={:?}",
            shape(&actual),
            shape(&expected)
        );
    }
    let (revision,charged,sum):(i64,i64,i64)=sqlx::query_as("SELECT i.revision,i.history_encoded_bytes,
      (SELECT sum(j.encoded_bytes)::bigint FROM rss_saga.journal j WHERE j.tenant_id=i.tenant_id AND j.saga_id=i.saga_id)
      FROM rss_saga.instances i WHERE tenant_id=$1::text::uuid AND saga_id=$2").bind(s.tenant().to_string()).bind(s.id()).fetch_one(&db.admin).await?;
    ensure!(
        revision == expected.len() as i64 && charged == sum,
        "revision {revision} for {} events, charged {charged} bytes for {sum} journal bytes",
        expected.len()
    );
    Ok(())
}
pub async fn register(store: &PgStore, s: Scope, d: &Definition, run: &Run) -> Result<()> {
    Ok(store
        .register(s, d, history_capacity()?, &run.control())
        .await?)
}
