use super::*;
use anyhow::Context as _;

#[tokio::test]
async fn catalog_admission_and_sealed_receipt_with_column_grants() -> anyhow::Result<()> {
    pg::prove(&[SCHEMA], read_as_restricted_role).await
}

async fn read_as_restricted_role(db: &pg::Database) -> anyhow::Result<()> {
    let writer = store(db).await?;
    let inputs = seed_tenants(&writer).await?;
    sqlx::raw_sql(
        "REVOKE ALL ON ALL TABLES IN SCHEMA rss_observation FROM proof_reader;
          REVOKE USAGE ON SCHEMA rss_observation FROM proof_reader",
    )
    .execute(&db.admin)
    .await?;
    let pool = db.reader().await?;
    let reader = PgStore::new(pool.clone(), TestClock, deadline()).await?;
    let input = &inputs[0];
    let access = read(input.scope())?;
    let id = input.batch().id();
    assert_eq!(
        reader
            .lookup(&access, id, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::Unauthorized
    );
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_observation TO proof_reader;
          GRANT SELECT(tenant_id,scope,batch_id,fingerprint,received_at,decision,applicable) ON rss_observation.batches TO proof_reader").execute(&db.admin).await?;
    for batch in &inputs {
        verify_visibility(&reader, &pool, batch).await?;
    }
    assert_corruption(db, &reader, &pool, &access, id).await?;
    reader.close(deadline()).await?;
    Ok(())
}

async fn seed_tenants(writer: &PgStore<TestClock>) -> anyhow::Result<Vec<VerifiedBatch>> {
    let mut inputs = Vec::new();
    for tenant in [pg::TENANT, pg::OTHER] {
        let s = scope(tenant, "object", "one")?;
        activate(writer, &s, None).await?;
        let input = snapshot(&s, "same", 0)?;
        writer.receive(&input, deadline()).await?;
        inputs.push(input);
    }
    Ok(inputs)
}
async fn verify_visibility(
    reader: &PgStore<TestClock>,
    pool: &sqlx::PgPool,
    input: &VerifiedBatch,
) -> anyhow::Result<()> {
    let LookupOutcome::Found(receipt) = reader
        .lookup(&read(input.scope())?, input.batch().id(), deadline())
        .await?
    else {
        anyhow::bail!("expected sealed receipt")
    };
    assert_eq!(receipt.fingerprint, input.fingerprint());
    let mut tx = pg::begin(pool, &input.scope().tenant().to_string()).await?;
    let visible: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT fingerprint FROM rss_observation.batches")
            .fetch_all(&mut *tx)
            .await?;
    assert_eq!(visible, [input.fingerprint().as_slice()]);
    let denied = sqlx::query("SELECT raw FROM rss_observation.batches")
        .execute(&mut *tx)
        .await
        .err()
        .context("operation unexpectedly succeeded")?;
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    tx.rollback().await?;
    Ok(())
}
async fn assert_corruption(
    db: &pg::Database,
    reader: &PgStore<TestClock>,
    pool: &sqlx::PgPool,
    access: &ReadGrant,
    id: &Id,
) -> anyhow::Result<()> {
    assert!(matches!(
        reader
            .lookup(access, &Id::new("absent")?, deadline())
            .await?,
        LookupOutcome::NotFound
    ));
    sqlx::query("UPDATE rss_observation.batches SET applicable=false,log_position=NULL WHERE tenant_id=$1::uuid").bind(pg::TENANT).execute(&db.admin).await?;
    assert_eq!(
        reader
            .lookup(access, id, deadline())
            .await
            .err()
            .context("operation unexpectedly succeeded")?
            .kind(),
        ErrorKind::Invariant
    );
    sqlx::query("ALTER TABLE rss_observation.batches NO FORCE ROW LEVEL SECURITY")
        .execute(&db.admin)
        .await?;
    assert!(
        matches!(PgStore::new(pool.clone(),TestClock,deadline()).await,Err(e) if e.kind()==ErrorKind::Invariant)
    );
    Ok(())
}
