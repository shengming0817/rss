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
    project_ready_sources(&scoped, &all, current, [&cold, &old, &tail]).await?;
    seed_dead_letter(db, &format!("{prefix}-current"), current).await?;
    assert!(scoped.has_dead_letters(current, deadline()?).await?);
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
    effect::table(&db.owner).await?;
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

#[tokio::test]
async fn authorized_dr_member_uses_its_own_receipt() -> Result<()> {
    run(Encoding::Utf8, authorized_member).await
}

async fn authorized_member(db: &Db) -> Result<()> {
    use rss_transactional_messaging::outbox::{OutboxMessage, PendingMessage};
    let old = binding(1)?;
    let current = binding(2)?;
    let id = "dr-member";
    effect::table(&db.owner).await?;
    seed(db, id, None, old).await?;
    let prior = projection(db, old, Write(TerminalDisposition::Succeeded)).await?;
    assert_eq!(
        one(&prior, old).await?.1.into_parts().0.status(),
        Status::Committed
    );
    seed(db, "not-authorized", None, old).await?;
    select_binding(db, current).await?;
    let p = projection(db, current, Write(TerminalDisposition::Succeeded))
        .await?
        .with_original_binding();
    assert!(!p.next_wakeup(current, deadline()?).await?.due_now());
    authorize_member(db, current, id).await?;
    let goal = OutboxMessage::new(current, &PendingMessage::new(message(id, TENANT, None)?));
    check_member_receipt(db, &p, &goal).await
}
async fn owner_at_epoch(
    db: &Db,
    bound: ExecutionBinding,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = db.owner.begin().await?;
    sqlx::query("SELECT set_config('rss.execution_epoch',$1,true)")
        .bind(bound.epoch().get().to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

async fn authorize_member(db: &Db, bound: ExecutionBinding, id: &str) -> Result<()> {
    let mut tx = owner_at_epoch(db, bound).await?;
    sqlx::query("INSERT INTO rss_transactional_messaging.dr_plans(tenant_id,operation_id,request_digest,lineage,epoch,kind,evidence)
        VALUES($1::uuid,'00000000-0000-0000-0000-000000002891',$2,$3,$4,'broker','{}')")
        .bind(TENANT).bind([7u8;32].as_slice()).bind(bound.storage().lineage().as_slice()).bind(bound.epoch().get()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_transactional_messaging.dr_members(tenant_id,operation_id,ordinal,message_id,consumer_group,fingerprint,outbox_seq,status)
        SELECT tenant_id,'00000000-0000-0000-0000-000000002891',0,message_id,'',fingerprint,seq,'pending' FROM rss_transactional_messaging.outbox WHERE message_id=$1")
        .bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
async fn check_member_receipt(
    db: &Db,
    p: &PgLocalProjection<Write, EphemeralKey>,
    goal: &rss_transactional_messaging::outbox::OutboxMessage,
) -> Result<()> {
    assert!(p.resolve_message(goal, deadline()?).await?.is_none());
    p.inject_next_projection_fault(PgTransactionFault::CommitPending, async {})?;
    let (id, attempt) = one_with_budget(p, goal.binding, Duration::from_secs(1)).await?;
    assert_eq!(id, goal.id.as_str());
    let (outcome, original, _) = attempt.into_parts();
    assert_eq!(outcome.status(), Status::CommitUnknown);
    assert!(p.resolve(&original, deadline()?).await?.is_none());
    let mut tx = owner_at_epoch(db, goal.binding).await?;
    sqlx::query("UPDATE rss_transactional_messaging.dr_members SET lease_until=retry_after WHERE message_id=$1 AND status='publishing'").bind(&id).execute(&mut *tx).await?;
    tx.commit().await?;
    let (fresh, attempt) = one(p, goal.binding).await?;
    assert_eq!(fresh, id);
    assert_eq!(attempt.into_parts().0.status(), Status::Committed);
    verify_completed_member(db, p, goal, &original).await
}
async fn verify_completed_member(
    db: &Db,
    p: &PgLocalProjection<Write, EphemeralKey>,
    goal: &rss_transactional_messaging::outbox::OutboxMessage,
    original: &PgProjectionRecovery,
) -> Result<()> {
    for receipt in [
        p.resolve(original, deadline()?).await?,
        p.resolve_message(goal, deadline()?).await?,
    ] {
        assert_eq!(
            receipt
                .context("missing completed member receipt")?
                .disposition(),
            TerminalDisposition::Succeeded
        );
    }
    let effects: i64 = sqlx::query_scalar("SELECT count(*) FROM public.effects")
        .fetch_one(&db.owner)
        .await?;
    assert_eq!(effects, 1);
    Ok(())
}

async fn project_ready_sources(
    scoped: &PgLocalProjection<Write, EphemeralKey>,
    all: &PgLocalProjection<Write, EphemeralKey>,
    current: ExecutionBinding,
    ids: [&str; 3],
) -> Result<()> {
    assert!(scoped.next_wakeup(current, deadline()?).await?.due_now());
    for (p, id) in [scoped, all, scoped].into_iter().zip(ids) {
        let (actual, attempt) = one(p, current).await?;
        assert_eq!(actual, id);
        assert_eq!(attempt.into_parts().0.status(), Status::Committed);
    }
    Ok(())
}
