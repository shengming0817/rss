use super::*;
use crate::{db::*, effect::Write};
use rss_transactional_messaging::{
    fence::StorageIdentity,
    observability::TransactionalMessagingTransactionStatus as Status,
    outbox::{OutboxRelayStore, OutboxSettlement},
    transaction::TerminalDisposition,
};

async fn select_binding(db: &Db, current: ExecutionBinding) -> Result<()> {
    let mut tx = db.owner.begin().await?;
    sqlx::query("UPDATE rss_transactional_messaging.storage_lineage SET target=$1,lineage=$2 WHERE singleton")
        .bind(current.storage().target().as_slice()).bind(current.storage().lineage().as_slice()).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=$1 WHERE tenant_id=$2::uuid",
    )
    .bind(current.epoch().get())
    .bind(TENANT)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn boundary(
    db: &Db,
    prefix: &str,
    prior: ExecutionBinding,
    current: ExecutionBinding,
) -> Result<()> {
    let old = format!("{prefix}-old");
    let tail = format!("{prefix}-tail");
    let cold = format!("{prefix}-cold");
    seed_dead_letter(db, prefix, prior).await?;
    seed(db, &old, Some(prefix), prior).await?;
    select_binding(db, current).await?;
    let scoped = projection(db, current, Write(TerminalDisposition::Succeeded))
        .await?
        .with_original_binding();
    let all = projection(db, current, Write(TerminalDisposition::Succeeded)).await?;
    seed(db, &tail, Some(prefix), current).await?;
    check_wakeup_and_dead_letters(&scoped, &all, current).await?;
    seed(db, &cold, None, current).await?;
    for (p, id) in [(&scoped, &cold), (&all, &old), (&scoped, &tail)] {
        let (actual, attempt) = one(p, current).await?;
        assert_eq!(&actual, id);
        assert_eq!(attempt.into_parts().0.status(), Status::Committed);
    }
    check_source_coordinates(db, &old, prior).await
}

async fn check_source_coordinates(db: &Db, old: &str, prior: ExecutionBinding) -> Result<()> {
    let coords:(i64,Vec<u8>,Vec<u8>)=sqlx::query_as("SELECT source_epoch,source_target,source_lineage FROM rss_transactional_messaging.outbox WHERE message_id=$1").bind(old).fetch_one(&db.owner).await?;
    assert_eq!(
        coords,
        (
            prior.epoch().get(),
            prior.storage().target().to_vec(),
            prior.storage().lineage().to_vec()
        )
    );
    Ok(())
}

#[tokio::test]
async fn original_claim_wakeup_and_dead_letters_follow_each_append_coordinate() -> Result<()> {
    run(Encoding::Utf8, scenario).await
}

async fn scenario(db: &Db) -> Result<()> {
    effect::table(db).await?;
    let old = binding(1)?;
    let epoch = binding(2)?;
    let target = ExecutionBinding::new(
        StorageIdentity::new([3; 16], epoch.storage().lineage())?,
        epoch.tenant(),
        epoch.epoch(),
    );
    let lineage = ExecutionBinding::new(
        StorageIdentity::new(target.storage().target(), [4; 16])?,
        target.tenant(),
        target.epoch(),
    );
    for (label, prior, current) in [
        ("epoch", old, epoch),
        ("target", epoch, target),
        ("lineage", target, lineage),
    ] {
        boundary(db, label, prior, current).await?;
    }
    Ok(())
}

async fn seed_dead_letter(db: &Db, prefix: &str, prior: ExecutionBinding) -> Result<()> {
    seed(db, &format!("{prefix}-dead"), None, prior).await?;
    let relay = PgOutboxStore::<()>::new(
        db.runtime(prior).await?,
        MessagingDomain::parse("orders")?,
        budget()?,
    )?;
    let dead = relay
        .claim_partition_heads(prior, NonZeroUsize::MIN, deadline()?)
        .await
        .into_result()?
        .into_iter()
        .next()
        .context("missing dead-letter seed")?;
    relay
        .settle(dead, OutboxSettlement::DeadLetter, deadline()?)
        .await
        .into_result()?;
    Ok(())
}

async fn check_wakeup_and_dead_letters(
    scoped: &PgLocalProjection<Write, EphemeralKey>,
    all: &PgLocalProjection<Write, EphemeralKey>,
    current: ExecutionBinding,
) -> Result<()> {
    assert!(!scoped.has_dead_letters(current, deadline()?).await?);
    assert!(all.has_dead_letters(current, deadline()?).await?);
    let idle = scoped.next_wakeup(current, deadline()?).await?;
    assert!(!idle.due_now() && idle.next_deadline().is_none());
    assert!(all.next_wakeup(current, deadline()?).await?.due_now());
    Ok(())
}
