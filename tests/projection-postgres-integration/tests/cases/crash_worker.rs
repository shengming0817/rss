use super::support::*;
struct Hold;
impl PgEffect for Hold {
    type Item = Event;
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        scope: &ProjectionScope,
        event: &Event,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        tx.with_connection(|conn| {
            Box::pin(async {
                sqlx::query("SET LOCAL application_name='projection-crash-child'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await?;
        Write.apply(tx, scope, event).await?;
        std::future::pending().await
    }
}
#[tokio::test]
#[ignore = "only the crash parent supplies a database and reaps this process"]
async fn hold_staged_effect() -> anyhow::Result<()> {
    let input: rss_examples::pg::Input = rss_examples::pg::read()?;
    let ctx = Context::new();
    let c = ctx.control();
    let store = PgStore::new(input.pool().await?, &c).await?;
    let scope = scope()?;
    let worker = store.projection(store.takeover(&scope, &DEFINITION, &c).await?, Hold)?;
    let event = Event::new(
        scope.source().clone(),
        Position::new(0)?,
        "paused",
        b"paused".to_vec(),
    )?;
    worker.execute(None, &event, &c).await?;
    anyhow::bail!("child unexpectedly finished")
}
