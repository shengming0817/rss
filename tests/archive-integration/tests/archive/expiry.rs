use crate::{combined::Archive, fixture, s3};
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging_recovery::archive::*;
use rss_transactional_messaging_recovery_s3::{Clock, S3ArchiveStore};

#[tokio::test]
async fn elapsed_exact_version_reconciles_and_keeps_source_and_replacement() -> Result<()> {
    s3::run(570, async |s| {
        let store = s3::store(s).await?;
        fixture::run(async |f| reconcile(f, s, &store).await).await
    })
    .await
}

async fn source(f: &fixture::Fixture, a: &Archive) -> Result<(String, Vec<u8>)> {
    Ok(sqlx::query_as(
        "SELECT message_id,fingerprint FROM rss_transactional_messaging.consumer_dead_letter
                        WHERE tenant_id=$1::uuid AND id=$2::uuid",
    )
    .bind(a.bound.tenant().to_string())
    .bind(a.request.request().id().to_string())
    .fetch_one(&f.admin)
    .await?)
}

async fn recorded_snapshot(
    f: &fixture::Fixture,
    store: &S3ArchiveStore,
    a: &Archive,
) -> Result<Object> {
    let claim =
        a.pg.claim(a.bound, &a.request, deadline()?)
            .await
            .into_result()?;
    let request = a.request.request();
    let key = format!(
        "consumer/{}/{}/{}.v1.enc",
        a.bound.tenant(),
        request.id(),
        claim.generation
    );
    let p = s3::prepared(
        &key,
        b"previously purged version",
        s3::Wall.unix_seconds() + 4,
    )?;
    let object = store.put(&p, deadline()?).await?;
    // Restore a post-purge snapshot near expiry. The regular purge proof is exercised separately.
    let mut tx = a.admin_tx(f).await?;
    sqlx::query(
        "INSERT INTO rss_transactional_messaging.archive_objects
                 (tenant_id,operation_id,generation,object,verified,verified_epoch,verified_lineage)
                 VALUES ($1::uuid,$2::uuid,$3::uuid,$4,true,1,decode(repeat('02',16),'hex'))",
    )
    .bind(a.bound.tenant().to_string())
    .bind(request.operation().to_string())
    .bind(claim.generation)
    .bind(serde_json::to_value(&object)?)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE rss_transactional_messaging.consumer_dead_letter SET capsule=NULL WHERE tenant_id=$1::uuid AND id=$2::uuid")
        .bind(a.bound.tenant().to_string()).bind(request.id().to_string()).execute(&mut *tx).await?;
    sqlx::query("UPDATE rss_transactional_messaging.archive_jobs SET purged=true WHERE tenant_id=$1::uuid AND operation_id=$2::uuid")
        .bind(a.bound.tenant().to_string()).bind(request.operation().to_string()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(object)
}

async fn reconcile(
    f: &fixture::Fixture,
    s: &testkit::S3ArchiveFixture,
    store: &S3ArchiveStore,
) -> Result<()> {
    let a = Archive::new(f).await?;
    let identity = source(f, &a).await?;
    let old = recorded_snapshot(f, store, &a).await?;
    let replacement = s3::prepared(
        &old.key,
        b"replacement version",
        s3::Wall.unix_seconds() + 600,
    )?;
    let version = s3::write_version(s, &replacement).await?;
    // The SQL repository classifies expiry against its own database clock.
    sqlx::query(
        "SELECT pg_sleep(greatest(0,$1::bigint+1-extract(epoch FROM clock_timestamp()))::float8)",
    )
    .bind(old.retain_until)
    .execute(&f.admin)
    .await?;
    a.expire_lease(f).await?;
    assert_eq!(a.run(store, 1).await?.into_result()?, Outcome::Retained);
    s.delete_expired_version(
        &old.key,
        old.version.as_deref().context("recorded version")?,
    )
    .await?;
    a.expire_lease(f).await?;
    assert_eq!(a.run(store, 1).await?.into_result()?, Outcome::Reconciled);
    verify_receipt(f, &a, identity).await?;
    verify_replacement(store, replacement, version).await
}
async fn verify_replacement(
    store: &S3ArchiveStore,
    replacement: Prepared,
    version: String,
) -> Result<()> {
    let mut exact = replacement.object;
    exact.version = Some(version);
    let live = store
        .inspect(&exact, true, deadline()?)
        .await?
        .context("same-key replacement disappeared")?;
    assert_eq!(live.object, exact);
    assert_eq!(live.bytes.as_deref(), Some(replacement.bytes.as_slice()));
    Ok(())
}

async fn verify_receipt(
    f: &fixture::Fixture,
    a: &Archive,
    identity: (String, Vec<u8>),
) -> Result<()> {
    let operation = a.request.request().operation();
    a.pg.close().await;
    let reopened = Archive::with_operation(f, operation).await?;
    assert_eq!(
        reopened
            .pg
            .receipt(reopened.bound, &reopened.request, deadline()?)
            .await?,
        Some(Outcome::Reconciled)
    );
    assert_eq!(source(f, &reopened).await?, identity);
    assert!(reopened.capsule(f).await?.is_none());
    reopened.pg.close().await;
    Ok(())
}
