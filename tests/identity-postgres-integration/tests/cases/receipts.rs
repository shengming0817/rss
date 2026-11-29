//! Profile receipts under the real runtime role and original transaction owner.
#![allow(
    clippy::unwrap_used,
    reason = "bounded fixture values and expected committed receipts"
)]
use crate::support::*;
use rss_identity_postgres::*;
use rss_request_context::Deadline;
use rss_transactional_messaging_postgres::PgTransactionFault;
use std::{sync::Arc, time::Duration};

const DAY_MS: i64 = 86_400_000;

fn operation(ms: i64) -> ProfileOperationId {
    let ts = uuid::Timestamp::from_unix(
        uuid::NoContext,
        (ms / 1000) as u64,
        (ms % 1000) as u32 * 1_000_000,
    );
    uuid::Uuid::new_v7(ts).try_into().unwrap()
}

fn change(id: ProfileOperationId, revision: i64) -> ProfileChange {
    ProfileChange {
        operation_id: id,
        expected_revision: revision,
        value: None,
    }
}

async fn now(f: &Fixture) -> anyhow::Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
            .fetch_one(&f.owner)
            .await?,
    )
}

async fn advance(f: &Fixture, ms: i64) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE identity_authority.tenant_state SET value=$2 WHERE tenant_id=$1::uuid AND kind='receipt_clock'",
    )
    .bind(A)
    .bind(ms)
    .execute(&f.owner)
    .await?;
    Ok(())
}

async fn capacity(f: &Fixture, slots: u32) -> anyhow::Result<Authority> {
    Ok(Authority::connect_runtime(
        f.runtime.clone(),
        Arc::new(rss_identity_core::account::PasswordKdf::new(
            4usize.try_into()?,
            (128u64 * 1024 * 1024).try_into()?,
        )?),
        f.config().with_profile_receipt_capacity(slots.try_into()?),
        binding(f.key.tenant),
        f.policy.clone(),
        deadline(),
    )
    .await?)
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered real PG interleavings and assertions"
)]
pub async fn admission_after_quota_changes_and_concurrent_reclamation(
    pg: &testkit::PgTlsFixture,
) -> anyhow::Result<()> {
    let f = Fixture::new(pg, rss_audit_postgres::Integrity::Plain).await?;
    f.bootstrap().await?;
    let actor = f.actor().await?;
    // Seed one coherent revision history, including the Profile row the real writer owns.
    let initial = now(&f).await?;
    let ids: Vec<_> = (1..8192).map(|_| operation(initial).as_uuid()).collect();
    let mut tx = f.owner.begin().await?;
    sqlx::query("INSERT INTO identity_authority.local_profiles(tenant_id,principal_id,revision) VALUES ($1::uuid,$2,8191)")
        .bind(A).bind(f.key.principal.as_uuid()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO identity_authority.profile_operations(tenant_id,operation_id,principal_id,actor,digest,revision,accepted_at_ms)
        SELECT $1::uuid,id,$2,$2,decode(repeat('00',32),'hex'),revision,$4 FROM unnest($3::uuid[]) WITH ORDINALITY AS seed(id,revision)")
        .bind(A).bind(f.key.principal.as_uuid()).bind(ids).bind(initial).execute(&mut *tx).await?;
    tx.commit().await?;
    let normal = capacity(&f, 8192).await?;
    let left = change(operation(initial), 8191);
    let right = change(operation(initial - 1), 8191);
    let a = f.actor().await?;
    let b = f.actor().await?;
    let audit = f.events().await?;
    let (one, two) = tokio::join!(
        normal.update_local_profile(a, f.key, left.clone(), deadline()),
        normal.update_local_profile(b, f.key, right.clone(), deadline())
    );
    let winner = match (one, two) {
        (Ok(r), Err(AuthorityError::ProfileReceiptCapacityReached)) if r.revision == 8192 => left,
        (Err(AuthorityError::ProfileReceiptCapacityReached), Ok(r)) if r.revision == 8192 => right,
        _ => anyhow::bail!("last receipt slot did not have exactly one winner"),
    };
    let small = capacity(&f, 1).await?;
    assert_eq!(
        small
            .update_local_profile(f.actor().await?, f.key, winner.clone(), deadline())
            .await?
            .revision,
        8192
    );
    assert!(matches!(
        small
            .update_local_profile(
                f.actor().await?,
                f.key,
                change(operation(initial), 8192),
                deadline()
            )
            .await,
        Err(AuthorityError::ProfileReceiptCapacityReached)
    ));
    assert_eq!(f.events().await?, audit + 1);
    let large = capacity(&f, 8193).await?;
    // Older client time arrives last; acceptance order owns the live suffix.
    large
        .update_local_profile(
            f.actor().await?,
            f.key,
            change(operation(initial - 1000), 8192),
            deadline(),
        )
        .await?;
    let last: i64 =
        sqlx::query_scalar("SELECT max(accepted_at_ms) FROM identity_authority.profile_operations")
            .fetch_one(&f.owner)
            .await?;
    let mut future = last + DAY_MS;
    advance(&f, future).await?;
    // The physical wall clock stays behind the durable floor across Authority reconstruction.
    let small = capacity(&f, 1).await?;
    let retry = change(operation(future), 8193);
    sqlx::raw_sql("CREATE FUNCTION public.reject_reclamation_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rollback'; END $$;
                   CREATE TRIGGER fail_audit BEFORE INSERT ON rss_audit.records FOR EACH ROW EXECUTE FUNCTION public.reject_reclamation_event()")
        .execute(&f.owner).await?;
    assert!(matches!(
        small
            .update_local_profile(f.actor().await?, f.key, retry.clone(), deadline())
            .await,
        Err(AuthorityError::RolledBack(_))
    ));
    sqlx::raw_sql("DROP TRIGGER fail_audit ON rss_audit.records")
        .execute(&f.owner)
        .await?;
    let (rows, live):(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE accepted_at_ms>$1) FROM identity_authority.profile_operations")
        .bind(future-DAY_MS).fetch_one(&f.owner).await?;
    assert_eq!((rows, live), (8193, 0));
    let progress = || {
        sqlx::query_scalar::<_, i64>("SELECT reclaimed_through FROM identity_authority.local_profiles WHERE tenant_id=$1::uuid AND principal_id=$2")
        .bind(A).bind(f.key.principal.as_uuid()).fetch_one(&f.owner)
    };
    assert_eq!(progress().await?, 0);
    assert_eq!(
        small
            .read_local_profile(&actor, f.key, deadline())
            .await?
            .revision,
        8193
    );
    assert!(
        small
            .local_profile_receipt(&actor, f.key, retry.operation_id, deadline())
            .await?
            .is_none()
    );
    assert_eq!(f.events().await?, audit + 2);
    assert_eq!(
        small
            .update_local_profile(f.actor().await?, f.key, retry.clone(), deadline())
            .await?
            .revision,
        8194
    );
    assert_eq!(
        small
            .update_local_profile(f.actor().await?, f.key, retry, deadline())
            .await?
            .revision,
        8194
    );
    let physical: i64 =
        sqlx::query_scalar("SELECT count(*) FROM identity_authority.profile_operations")
            .fetch_one(&f.owner)
            .await?;
    assert_eq!(physical, 8193 - 63);
    assert_eq!(progress().await?, 64);
    assert_eq!(f.events().await?, audit + 3);
    future += DAY_MS;
    advance(&f, future).await?;
    for i in 1..3 {
        let revision = 8193 + i;
        let first = change(operation(future), revision);
        let second = change(operation(future), revision);
        let a = f.actor().await?;
        let b = f.actor().await?;
        let (one, two) = tokio::join!(
            small.update_local_profile(a, f.key, first, deadline()),
            small.update_local_profile(b, f.key, second, deadline())
        );
        assert!(matches!(
            (one, two),
            (Ok(_), Err(AuthorityError::ProfileReceiptCapacityReached))
                | (Err(AuthorityError::ProfileReceiptCapacityReached), Ok(_))
        ));
        let (rows,live):(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE accepted_at_ms>$1) FROM identity_authority.profile_operations")
            .bind(future-DAY_MS).fetch_one(&f.owner).await?;
        assert_eq!((rows, live), (8193 - (i + 1) * 63, 1));
        assert_eq!(progress().await?, 64 * (i + 1));
        assert_eq!(
            small
                .read_local_profile(&actor, f.key, deadline())
                .await?
                .revision,
            revision + 1
        );
        future += DAY_MS;
        advance(&f, future).await?;
    }
    assert_eq!(f.events().await?, audit + 5);
    assert!(matches!(
        small
            .update_local_profile(
                f.actor().await?,
                f.key,
                change(winner.operation_id, 8196),
                deadline()
            )
            .await,
        Err(AuthorityError::ProfileOperationExpired)
    ));
    f.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered real PG interleavings and assertions"
)]
pub async fn receipt_visibility_expiry_and_uncertain_writes(
    pg: &testkit::PgTlsFixture,
) -> anyhow::Result<()> {
    let f = Fixture::new(pg, rss_audit_postgres::Integrity::Plain).await?;
    f.bootstrap().await?;
    let target = f
        .store
        .create_local_account(f.actor().await?, login("other"), password(), deadline())
        .await?
        .key();
    f.policy.managers.write().unwrap().push(target);
    let session = f
        .store
        .login_local(
            binding(target.tenant),
            login("other"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let other = f
        .store
        .inspect_session(
            binding(target.tenant),
            crate::federation_support::secret(&session),
            deadline(),
        )
        .await?;
    let issued = f
        .store
        .login_local(
            binding(f.system_key.tenant),
            login("platform"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let system = f
        .store
        .inspect_session(
            binding(f.system_key.tenant),
            rss_identity_core::session::SessionSecret::parse(issued.secret().expose().into())?,
            deadline(),
        )
        .await?;
    let reader = f.actor().await?;
    let start = now(&f).await? + 60_000;
    advance(&f, start).await?;
    let c = change(operation(start - 299_999), 0);
    let actor = f.actor().await?;
    let audit = f.events().await?;
    f.runtime
        .inject_next_transaction_fault(PgTransactionFault::CommitPending);
    assert!(matches!(
        f.store
            .update_local_profile(
                actor,
                f.key,
                c.clone(),
                Deadline::from_timeout(&Timer, Duration::from_millis(500))?
            )
            .await,
        Err(AuthorityError::CommitUnknown(_))
    ));
    assert!(
        f.store
            .local_profile_receipt(&reader, f.key, c.operation_id, deadline())
            .await?
            .is_none()
    );
    assert_eq!(f.events().await?, audit);
    let actor = f.actor().await?;
    f.runtime
        .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    assert!(matches!(
        f.store
            .update_local_profile(actor, f.key, c.clone(), deadline())
            .await,
        Err(AuthorityError::CommitUnknown(_))
    ));
    assert_eq!(
        f.store
            .local_profile_receipt(&reader, f.key, c.operation_id, deadline())
            .await?
            .unwrap()
            .revision,
        1
    );
    assert!(
        f.store
            .local_profile_receipt(&other, f.key, c.operation_id, deadline())
            .await?
            .is_none()
    );
    assert!(
        f.store
            .local_profile_receipt(&reader, target, c.operation_id, deadline())
            .await?
            .is_none()
    );
    assert!(matches!(
        f.store
            .update_local_profile(other, f.key, c.clone(), deadline())
            .await,
        Err(AuthorityError::OperationConflict)
    ));
    assert!(matches!(
        f.store
            .update_local_profile(f.actor().await?, target, c.clone(), deadline())
            .await,
        Err(AuthorityError::OperationConflict)
    ));
    assert!(matches!(
        f.store
            .update_local_profile(
                f.actor().await?,
                f.key,
                change(c.operation_id, 1),
                deadline()
            )
            .await,
        Err(AuthorityError::OperationConflict)
    ));
    assert!(matches!(
        f.store
            .local_profile_receipt(&system, f.key, c.operation_id, deadline())
            .await,
        Err(AuthorityError::Rejected)
    ));
    assert!(
        f.store
            .local_profile_receipt(&system, f.system_key, c.operation_id, deadline())
            .await?
            .is_none()
    );
    advance(&f, start + DAY_MS - 1).await?;
    assert_eq!(
        f.store
            .update_local_profile(f.actor().await?, f.key, c.clone(), deadline())
            .await?
            .revision,
        1
    );
    assert_eq!(f.events().await?, audit + 1);
    advance(&f, start + DAY_MS).await?;
    assert!(matches!(
        f.store
            .local_profile_receipt(&reader, f.key, c.operation_id, deadline())
            .await,
        Err(AuthorityError::ProfileOperationExpired)
    ));
    // Force physical deletion then try the old ID with both a new revision and a different target.
    f.store
        .update_local_profile(
            f.actor().await?,
            f.key,
            change(operation(start + DAY_MS), 1),
            deadline(),
        )
        .await?;
    for (key, rev) in [(f.key, 2), (target, 0)] {
        assert!(matches!(
            f.store
                .update_local_profile(
                    f.actor().await?,
                    key,
                    change(c.operation_id, rev),
                    deadline()
                )
                .await,
            Err(AuthorityError::ProfileOperationExpired)
        ));
    }
    f.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered real PG interleavings and assertions"
)]
pub async fn receipt_lookup_keeps_original_proof_deadline_while_waiting(
    pg: &testkit::PgTlsFixture,
) -> anyhow::Result<()> {
    use rss_identity_core::session::SessionSecret;

    let f = Fixture::new(pg, rss_audit_postgres::Integrity::Plain).await?;
    f.bootstrap().await?;
    let session = f.login().await?;
    let secret = || SessionSecret::parse(session.secret().expose().into());
    let actor = Arc::new(
        f.store
            .inspect_session(
                binding(f.key.tenant),
                secret()?,
                Deadline::from_timeout(&Timer, Duration::from_secs(2))?,
            )
            .await?,
    );
    let fresh = f
        .store
        .authenticate_session(binding(f.key.tenant), secret()?, deadline())
        .await?;
    let mut tx = f.owner.begin().await?;
    let blocker: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM identity_authority.tenant_state WHERE tenant_id=$1::uuid AND kind='receipt_clock' FOR UPDATE",
    )
    .bind(A)
    .fetch_one(&mut *tx)
    .await?;
    let key = f.key;
    let store = f.store.clone();
    let reader = actor.clone();
    let stale = operation(1);
    let lookup = tokio::spawn(async move {
        store
            .local_profile_receipt(&reader, key, stale, deadline())
            .await
    });
    wait_for_blocked_backend(&f, blocker).await?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while actor.assurance().is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    tx.commit().await?;
    assert!(matches!(lookup.await?, Err(AuthorityError::Rejected)));
    let floor: i64 = sqlx::query_scalar(
        "SELECT value FROM identity_authority.tenant_state WHERE tenant_id=$1::uuid AND kind='receipt_clock'",
    )
    .bind(A)
    .fetch_one(&f.owner)
    .await?;
    assert_eq!(floor, 0);
    assert!(matches!(
        f.store
            .local_profile_receipt(&fresh, key, stale, deadline())
            .await,
        Err(AuthorityError::ProfileOperationExpired)
    ));
    let persisted: i64 = sqlx::query_scalar(
        "SELECT value FROM identity_authority.tenant_state WHERE tenant_id=$1::uuid AND kind='receipt_clock'",
    )
    .bind(A)
    .fetch_one(&f.owner)
    .await?;
    assert!(persisted > 0);
    f.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered real PG interleavings and assertions"
)]
pub async fn concurrent_accounts_share_one_operation_id_namespace(
    pg: &testkit::PgTlsFixture,
) -> anyhow::Result<()> {
    let f = Fixture::new(pg, rss_audit_postgres::Integrity::Plain).await?;
    f.bootstrap().await?;
    let second = f
        .store
        .create_local_account(f.actor().await?, login("other"), password(), deadline())
        .await?;
    let second = second.key();
    f.policy.managers.write().unwrap().push(second);
    let right_cookie = f
        .store
        .login_local(
            binding(second.tenant),
            login("other"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let right_actor = f
        .store
        .inspect_session(
            binding(second.tenant),
            crate::federation_support::secret(&right_cookie),
            deadline(),
        )
        .await?;
    let system_cookie = f
        .store
        .login_local(
            binding(f.system_key.tenant),
            login("platform"),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?;
    let system_actor = f
        .store
        .inspect_session(
            binding(f.system_key.tenant),
            crate::federation_support::secret(&system_cookie),
            deadline(),
        )
        .await?;
    let left_actor = f.actor().await?;
    let id = operation(now(&f).await?);
    // Pause the first writer after it has obtained its real receipt clock lock.
    sqlx::raw_sql("CREATE FUNCTION public.pause_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(3375,11); RETURN NEW; END $$;
        CREATE TRIGGER pause_receipt AFTER INSERT ON identity_authority.profile_operations
        FOR EACH ROW WHEN (NEW.tenant_id='11111111-1111-4111-8111-111111111111') EXECUTE FUNCTION public.pause_receipt()")
        .execute(&f.owner).await?;
    let mut blocker = f.owner.begin().await?;
    let pid: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock(3375,11)")
            .fetch_one(&mut *blocker)
            .await?;
    let key = f.key;
    let store = f.store.clone();
    let left = tokio::spawn(async move {
        store
            .update_local_profile(left_actor, key, change(id, 0), deadline())
            .await
    });
    let writer = wait_for_blocked_backend(&f, pid).await?;
    let store = f.store.clone();
    let right = tokio::spawn(async move {
        store
            .update_local_profile(right_actor, second, change(id, 0), deadline())
            .await
    });
    let waiter = wait_for_blocked_backend(&f, writer).await?;
    let waits_on_clock: bool = sqlx::query_scalar(
        "SELECT query LIKE '%receipt_clock%FOR UPDATE%' FROM pg_stat_activity WHERE pid=$1",
    )
    .bind(waiter)
    .fetch_one(&f.owner)
    .await?;
    assert!(waits_on_clock);
    let other = change(operation(now(&f).await?), 0);
    assert_eq!(
        f.store
            .update_local_profile(system_actor, f.system_key, other, deadline())
            .await?
            .revision,
        1
    );
    let blocked_us:i64=sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp()-min(waitstart))*1000000)::bigint FROM pg_locks WHERE pid=$1 AND NOT granted")
        .bind(waiter).fetch_one(&f.owner).await?;
    println!("IDENTITY_CONTROL receipt_clock_wait_us_at_cross_tenant_commit={blocked_us}");
    blocker.commit().await?;
    assert_eq!(left.await??.revision, 1);
    assert!(matches!(
        right.await?,
        Err(AuthorityError::OperationConflict)
    ));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_authority.profile_operations WHERE operation_id=$1",
    )
    .bind(id.as_uuid())
    .fetch_one(&f.owner)
    .await?;
    assert_eq!(count, 1);
    f.close().await;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered real PG interleavings and assertions"
)]
pub async fn receipt_write_deadline_covers_receipt_insert_wait(
    pg: &testkit::PgTlsFixture,
) -> anyhow::Result<()> {
    let f = Fixture::new(pg, rss_audit_postgres::Integrity::Plain).await?;
    f.bootstrap().await?;
    let session = f.login().await?;
    let short = f
        .store
        .inspect_session(
            binding(f.key.tenant),
            rss_identity_core::session::SessionSecret::parse(session.secret().expose().into())?,
            Deadline::from_timeout(&Timer, Duration::from_secs(2))?,
        )
        .await?;
    let id = operation(now(&f).await?);
    let before = f.events().await?;
    let mut blocker = f.owner.begin().await?;
    sqlx::query("LOCK TABLE identity_authority.profile_operations IN SHARE MODE")
        .execute(&mut *blocker)
        .await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await?;
    let key = f.key;
    let store = f.store.clone();
    let writer = tokio::spawn(async move {
        store
            .update_local_profile(short, key, change(id, 0), deadline())
            .await
    });
    wait_for_blocked_backend(&f, pid).await?;
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await??
            .is_err()
    );
    blocker.rollback().await?;
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_authority.profile_operations WHERE operation_id=$1",
    )
    .bind(id.as_uuid())
    .fetch_one(&f.owner)
    .await?;
    assert_eq!(rows, 0);
    let profiles:i64=sqlx::query_scalar("SELECT count(*) FROM identity_authority.local_profiles WHERE tenant_id=$1::uuid AND principal_id=$2")
        .bind(A).bind(f.key.principal.as_uuid()).fetch_one(&f.owner).await?;
    assert_eq!(profiles, 0);
    assert_eq!(f.events().await?, before);
    f.close().await;
    Ok(())
}
