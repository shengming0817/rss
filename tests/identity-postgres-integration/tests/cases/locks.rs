//! Public readers and mutations contend on the real fenced runtime connection.
use crate::{federation_support::secret, support::*};
use rss_identity_core::account::AccountKey;
use rss_identity_core::{account::PasswordKdf, directory::AccountQuery};
use rss_identity_postgres::*;
use rss_request_context::{Clock, Deadline};
use std::{sync::Arc, time::Duration};

async fn inspect(
    store: &Authority,
    tenant: rss_request_context::TenantId,
    cookie: &IssuedSession,
) -> anyhow::Result<AuthenticatedSession> {
    Ok(store
        .inspect_session(binding(tenant), secret(cookie), deadline())
        .await?)
}
async fn issued(f: &Fixture, name: &str) -> anyhow::Result<IssuedSession> {
    Ok(f.store
        .login_local(
            binding(f.key.tenant),
            login(name),
            password(),
            source(),
            None,
            deadline(),
        )
        .await?)
}
async fn pid(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> anyhow::Result<i32> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await?)
}

struct GatedPolicy(Arc<HostPolicy>);
impl ManagementPolicy for GatedPolicy {
    fn authorize<'a>(
        &'a self,
        context: &'a ManagementContext<'a>,
        c: &'a mut sqlx::PgConnection,
    ) -> futures::future::BoxFuture<'a, Result<ReauthenticationRequirement, ManagementDenied>> {
        Box::pin(async move {
            let result = self.0.authorize(context, c).await?;
            if matches!(
                context.operation(),
                ManagementOperation::ReadAccount | ManagementOperation::UpdateLocalProfile
            ) {
                sqlx::query("SELECT pg_advisory_xact_lock_shared(3375,4)")
                    .execute(&mut *c)
                    .await
                    .map_err(|_| ManagementDenied)?;
                use rss_identity_postgres::platform::{PlatformBinding, admit_platform_subject_on};
                let subject = PlatformBinding {
                    instance: context.instance(),
                    account: context.target().ok_or(ManagementDenied)?,
                    binding_id: uuid::Uuid::from_u128(3375),
                    binding_epoch: 1,
                    source_id: uuid::Uuid::from_u128(12),
                    source_version: 1,
                    external_identity: None,
                };
                admit_platform_subject_on(c, context.instance(), &subject, None)
                    .await
                    .map_err(|_| ManagementDenied)?;
            }
            Ok(result)
        })
    }
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered two-transaction password and disable races"
)]
async fn account_read(f: &Fixture, other: &IssuedSession) -> anyhow::Result<()> {
    let guarded = Authority::connect_runtime(
        f.runtime.clone(),
        Arc::new(PasswordKdf::new(
            4usize.try_into()?,
            (128u64 * 1024 * 1024).try_into()?,
        )?),
        f.config()
            .with_platform(Arc::new(super::platform_page::Verifier::default())),
        binding(f.key.tenant),
        Arc::new(GatedPolicy(f.policy.clone())),
        deadline(),
    )
    .await?;
    let target = f
        .store
        .create_local_account(
            f.actor().await?,
            login("target-read"),
            password(),
            deadline(),
        )
        .await?
        .key();
    policy_before_page(f, &guarded, target, other).await?;
    account_expiry(f, target).await?;
    for disable in [false, true] {
        let actor = f.actor().await?;
        let writer = f.actor().await?;
        let mut gate = f.owner.begin().await?;
        let blocker = pid(&mut gate).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(3375,4)")
            .execute(&mut *gate)
            .await?;
        let store = guarded.clone();
        let read = tokio::spawn(async move { store.read_account(actor, target, deadline()).await });
        let reader = wait_for_blocked_backend(f, blocker).await?;
        // A completely independent account progresses while the targeted reader holds all its guards.
        f.store
            .authenticate_session(binding(f.key.tenant), secret(other), deadline())
            .await?;
        let store = f.store.clone();
        let write = tokio::spawn(async move {
            if disable {
                store
                    .set_account_enabled(writer, target, false, deadline())
                    .await
            } else {
                store
                    .reset_local_password(writer, target, password(), deadline())
                    .await
            }
        });
        wait_for_blocked_backend(f, reader).await?;
        gate.commit().await?;
        assert!(read.await??.enabled);
        assert_eq!(write.await??.enabled(), !disable);
    }
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "serialize three real host-policy entry points against a host-enabled page"
)]
async fn policy_before_page(
    f: &Fixture,
    store: &Authority,
    target: AccountKey,
    other: &IssuedSession,
) -> anyhow::Result<()> {
    let cookie = issued(f, "target-read").await?;
    for case in ["account", "profile_write", "receipt_lookup"] {
        let actor = f.actor().await?;
        let page_actor = inspect(store, target.tenant, &cookie).await?;
        let mut controller = f.owner.begin().await?;
        let blocker = pid(&mut controller).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(3375,4)")
            .execute(&mut *controller)
            .await?;
        let authority = store.clone();
        let op = tokio::spawn(async move {
            match case {
                "account" => authority
                    .read_account(actor, target, deadline())
                    .await
                    .map(drop),
                "profile_write" => authority
                    .update_local_profile(
                        actor,
                        target,
                        ProfileChange {
                            operation_id: ProfileOperationId::now(),
                            expected_revision: 0,
                            value: None,
                        },
                        deadline(),
                    )
                    .await
                    .map(drop),
                _ => authority
                    .local_profile_receipt(&actor, target, ProfileOperationId::now(), deadline())
                    .await
                    .map(drop),
            }
        });
        let owner = wait_for_blocked_backend(f, blocker).await?;
        let authority = store.clone();
        let page = tokio::spawn(async move {
            authority
                .list_sessions(page_actor, None, 16, deadline())
                .await
        });
        wait_for_blocked_backend(f, owner).await?;
        store
            .authenticate_session(binding(target.tenant), secret(other), deadline())
            .await?;
        controller.commit().await?;
        op.await??;
        page.await??;
    }
    Ok(())
}

async fn account_expiry(f: &Fixture, target: AccountKey) -> anyhow::Result<()> {
    use rss_request_context::ExecutionTimer;
    let issued = f.login().await?;
    let expires = Deadline::from_timeout(&Timer, Duration::from_secs(1))?;
    let actor = f
        .store
        .inspect_session(binding(target.tenant), secret(&issued), expires)
        .await?;
    let mut gate = f.owner.begin().await?;
    let blocker = pid(&mut gate).await?;
    sqlx::query("SELECT FROM identity_authority.accounts WHERE tenant_id=$1::uuid AND principal_id=$2 FOR UPDATE")
        .bind(target.tenant.to_string()).bind(target.principal.as_uuid()).fetch_one(&mut *gate).await?;
    let store = f.store.clone();
    let read = tokio::spawn(async move { store.read_account(actor, target, deadline()).await });
    wait_for_blocked_backend(f, blocker).await?;
    Timer.sleep_until(expires).await;
    gate.commit().await?;
    assert!(matches!(read.await?, Err(AuthorityError::Rejected)));
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "ordered public session writers against one paused account page"
)]
async fn personal_page(f: &Fixture, other: &IssuedSession) -> anyhow::Result<()> {
    let tenant = f.key.tenant;
    let key = f
        .store
        .create_local_account(f.actor().await?, login("paged"), password(), deadline())
        .await?
        .key();
    for action in ["issue", "activity", "rotate", "revoke", "all"] {
        f.reset_attempts().await?;
        let caller = issued(f, "paged").await?;
        let subject = issued(f, "paged").await?;
        let actor = inspect(&f.store, tenant, &caller).await?;
        let old_idle = if action == "activity" {
            Some(sqlx::query_scalar::<_,i64>("UPDATE identity_authority.sessions SET idle_expires_at=issued_at+60 WHERE tenant_id=$1::uuid AND session_id=$2 RETURNING idle_expires_at")
                .bind(tenant.to_string()).bind(subject.view().id.as_uuid()).fetch_one(&f.owner).await?)
        } else {
            None
        };
        let writer = inspect(&f.store, tenant, &subject).await?;
        let mut gate = f.owner.begin().await?;
        let blocker = pid(&mut gate).await?;
        sqlx::query("SELECT FROM identity_authority.sessions WHERE tenant_id=$1::uuid AND session_id=$2 FOR UPDATE")
            .bind(tenant.to_string()).bind(caller.view().id.as_uuid()).fetch_one(&mut *gate).await?;
        let store = f.store.clone();
        let list =
            tokio::spawn(async move { store.list_sessions(actor, None, 100, deadline()).await });
        let reader = wait_for_blocked_backend(f, blocker).await?;
        f.store
            .authenticate_session(binding(tenant), secret(other), deadline())
            .await?;
        let store = f.store.clone();
        let scope = binding(tenant);
        let subject_id = subject.view().id;
        let write = tokio::spawn(async move {
            match action {
                "issue" => store
                    .login_local(
                        scope,
                        login("paged"),
                        password(),
                        source(),
                        None,
                        deadline(),
                    )
                    .await
                    .map(drop),
                "activity" => store
                    .authenticate_session(scope, secret(&subject), deadline())
                    .await
                    .map(drop),
                "rotate" => store
                    .refresh_session(scope, secret(&subject), deadline())
                    .await
                    .map(drop),
                "revoke" => store.revoke_current_session(writer, deadline()).await,
                _ => store.revoke_all_sessions(writer, deadline()).await,
            }
        });
        wait_for_blocked_backend(f, reader).await?;
        gate.commit().await?;
        let page = list.await??;
        assert!(page.sessions.iter().any(|s| s.id == subject_id));
        write.await??;
        if let Some(old) = old_idle {
            assert!(
                page.sessions
                    .iter()
                    .any(|s| s.id == subject_id && s.idle_expires_at == old)
            );
            let new:i64=sqlx::query_scalar("SELECT idle_expires_at FROM identity_authority.sessions WHERE tenant_id=$1::uuid AND session_id=$2")
                .bind(tenant.to_string()).bind(subject_id.as_uuid()).fetch_one(&f.owner).await?;
            assert!(new > old);
        }
    }
    // Expiry of the original proof during the account wait cannot be renewed by a fresh read.
    let issued = issued(f, "paged").await?;
    let proof = f
        .store
        .inspect_session(
            binding(tenant),
            secret(&issued),
            Deadline::from_timeout(&Timer, Duration::from_secs(1))?,
        )
        .await?;
    let mut tx = f.owner.begin().await?;
    sqlx::query("SELECT FROM identity_authority.accounts WHERE tenant_id=$1::uuid AND principal_id=$2 FOR UPDATE")
        .bind(tenant.to_string()).bind(key.principal.as_uuid()).execute(&mut *tx).await?;
    let blocker = pid(&mut tx).await?;
    let store = f.store.clone();
    let waiting =
        tokio::spawn(async move { store.list_sessions(proof, None, 1, deadline()).await });
    wait_for_blocked_backend(f, blocker).await?;
    assert!(
        tokio::time::timeout(Duration::from_secs(4), waiting)
            .await??
            .is_err()
    );
    tx.rollback().await?;
    Ok(())
}

// Bound the held interval with a real handoff. The reader can only obtain its
// collection lock after this controller starts committing. Its next observed
// table wait or callback proves that it already holds the collection lock.
async fn collection_gate(
    f: &Fixture,
) -> anyhow::Result<(sqlx::Transaction<'static, sqlx::Postgres>, i32)> {
    let mut gate = f.owner.begin().await?;
    let id:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM identity_authority.tenants WHERE tenant_id=$1::uuid FOR UPDATE")
        .bind(f.key.tenant.to_string()).fetch_one(&mut *gate).await?;
    Ok((gate, id))
}
async fn observed_wait_us(f: &Fixture, pid: i32) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp()-min(waitstart))*1000000)::bigint FROM pg_locks WHERE pid=$1 AND NOT granted").bind(pid).fetch_one(&f.owner).await?)
}
#[allow(
    clippy::cognitive_complexity,
    reason = "independent tenant and slow-query gates for the same reader"
)]
async fn directory(f: &Fixture, other: &IssuedSession) -> anyhow::Result<()> {
    let actor = f.actor().await?;
    let tenant = f.key.tenant;
    let mut gate = f.owner.begin().await?;
    let blocker = pid(&mut gate).await?;
    sqlx::query("LOCK TABLE identity_authority.directory_revisions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await?;
    let store = f.store.clone();
    let query = AccountQuery::parse(None, None, Some("login"), None, 1)?;
    let (handoff, holder) = collection_gate(f).await?;
    let page =
        tokio::spawn(async move { store.list_accounts(actor, query, None, deadline()).await });
    let pid = wait_for_blocked_backend(f, holder).await?;
    let earliest = Timer.now();
    handoff.commit().await?;
    let reader = wait_for_blocked_backend(f, blocker).await?;
    assert_eq!(reader, pid);
    let latest = Timer.now();
    let store = f.store.clone();
    let cookie = secret(other);
    let start = Timer.now();
    let auth = tokio::spawn(async move {
        store
            .authenticate_session(binding(tenant), cookie, deadline())
            .await
    });
    let auth_pid = wait_for_blocked_backend(f, reader).await?;
    let wait_us = observed_wait_us(f, auth_pid).await?;
    let held_lower = (Timer.now() - latest).as_micros();
    gate.commit().await?;
    let page = page.await??;
    let settled = Timer.now();
    assert_eq!(page.accounts.len(), 1);
    auth.await??;
    println!(
        "IDENTITY_CONTROL slow_directory auth_lock_wait_lower_us={wait_us} collection_hold_lower_us={held_lower} collection_to_ack_upper_us={} authentication_us={}",
        (settled - earliest).as_micros(),
        (Timer.now() - start).as_micros()
    );
    Ok(())
}
async fn stable_host_read(
    mut read: PersonnelRead<'_>,
    query: &'static str,
    ready: tokio::sync::oneshot::Sender<(i32, std::time::Instant)>,
    hold: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), AuthorityError> {
    use sqlx::Row;
    let rows = read.query(query, Default::default(), 1).await?;
    let row = &rows[0];
    let before: i64 = row.try_get(1).map_err(|_| AuthorityError::Unavailable)?;
    let pid: i32 = row.try_get(0).map_err(|_| AuthorityError::Unavailable)?;
    ready
        .send((pid, Timer.now()))
        .map_err(|_| AuthorityError::Unavailable)?;
    hold.await.map_err(|_| AuthorityError::Unavailable)?;
    let rows = read.query(query, Default::default(), 1).await?;
    assert_eq!(
        rows[0]
            .try_get::<i64, _>(1)
            .map_err(|_| AuthorityError::Unavailable)?,
        before
    );
    Ok(())
}
#[allow(
    clippy::cognitive_complexity,
    reason = "ordered callbacks and explicit owner settlement"
)]
async fn host_collection(
    f: &Fixture,
    other: &IssuedSession,
    references: bool,
) -> anyhow::Result<()> {
    let tenant = f.key.tenant;
    let observer = f.actor().await?;
    let writer = f.actor().await?;
    let target = f
        .store
        .create_local_account(
            f.actor().await?,
            login(if references {
                "ref-list"
            } else {
                "people-list"
            }),
            password(),
            deadline(),
        )
        .await?
        .key();
    let _visible = issued(
        f,
        if references {
            "ref-list"
        } else {
            "people-list"
        },
    )
    .await?;
    let (ready, admitted) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel();
    let query = if references {
        "SELECT pg_backend_pid(),count(*) FROM identity_session_references"
    } else {
        "SELECT pg_backend_pid(),count(*) FROM identity_personnel WHERE active"
    };
    let store = f.store.clone();
    let (handoff, holder) = collection_gate(f).await?;
    let reader = tokio::spawn(async move {
        if references {
            store
                .with_session_references_read(binding(tenant), deadline(), move |r| {
                    Box::pin(stable_host_read(r, query, ready, hold))
                })
                .await
        } else {
            store
                .with_personnel_read(&observer, deadline(), move |r| {
                    Box::pin(stable_host_read(r, query, ready, hold))
                })
                .await
        }
    });
    let observed_reader = wait_for_blocked_backend(f, holder).await?;
    let earliest = Timer.now();
    handoff.commit().await?;
    let (reader_pid, admission) = admitted.await?;
    assert_eq!(observed_reader, reader_pid);
    let store = f.store.clone();
    let start = Timer.now();
    let cookie = secret(other);
    let auth = tokio::spawn(async move {
        store
            .authenticate_session(binding(tenant), cookie, deadline())
            .await
    });
    let auth_pid = wait_for_blocked_backend(f, reader_pid).await?;
    let store = f.store.clone();
    let change = tokio::spawn(async move {
        store
            .set_account_enabled(writer, target, false, deadline())
            .await
    });
    // Both requests have reached the provider before the host is allowed to finish.
    tokio::time::timeout(Duration::from_secs(10),async {
        loop {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>$2 AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))")
                .bind(reader_pid).bind(auth_pid).fetch_one(&f.owner).await?;
            if blocked {return anyhow::Ok(());}
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await??;
    let wait_us = observed_wait_us(f, auth_pid).await?;
    let held_lower = (Timer.now() - admission).as_micros();
    release
        .send(())
        .map_err(|_| anyhow::anyhow!("host transaction ended early"))?;
    reader.await??;
    let settled = Timer.now();
    auth.await??;
    println!(
        "IDENTITY_CONTROL host_references={references} auth_lock_wait_lower_us={wait_us} collection_hold_lower_us={held_lower} collection_to_ack_upper_us={} admitted_to_ack_us={} authentication_us={}",
        (settled - earliest).as_micros(),
        (settled - admission).as_micros(),
        (Timer.now() - start).as_micros()
    );
    assert!(!change.await??.enabled());
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "real provider withdrawal interleaved with a paused local reader"
)]
async fn withdrawn_while_waiting(f: &Fixture) -> anyhow::Result<()> {
    use crate::federation_support as oidc;
    let fed = oidc::service(f);
    let provider = oidc::enabled(f, &fed).await?;
    super::federation::link_fixture(f, &provider, "source-wait").await?;
    let state = oidc::begin(f, &fed, &provider).await?;
    let session = oidc::issued(oidc::finish(&fed, state, "source-wait").await?);
    let session_id = session.view().id;
    let before = f
        .store
        .list_sessions(f.actor().await?, None, 100, deadline())
        .await?;
    assert!(before.sessions.iter().any(|s| s.id == session_id));
    let proof = f.actor().await?;
    let local_id = proof.view().id;
    let admin = f.actor().await?;
    let mut gate = f.owner.begin().await?;
    let blocker = pid(&mut gate).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(3375,5)")
        .execute(&mut *gate)
        .await?;
    sqlx::raw_sql("CREATE FUNCTION public.pause_provider() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(3375,5); RETURN NEW; END $$;
        CREATE TRIGGER pause_provider AFTER UPDATE OF enabled ON identity_authority.providers FOR EACH ROW EXECUTE FUNCTION public.pause_provider()").execute(&f.owner).await?;
    let disable = tokio::spawn(async move {
        fed.enable_provider(admin, provider.id, provider.version, false, deadline())
            .await
    });
    let writer = wait_for_blocked_backend(f, blocker).await?;
    let store = f.store.clone();
    let page = tokio::spawn(async move { store.list_sessions(proof, None, 100, deadline()).await });
    wait_for_blocked_backend(f, writer).await?;
    gate.commit().await?;
    disable.await??;
    let after = page.await??;
    assert!(after.sessions.iter().any(|s| s.id == local_id));
    assert!(after.sessions.iter().all(|s| s.id != session_id));
    Ok(())
}

pub async fn run(f: &Fixture) -> anyhow::Result<()> {
    f.store
        .create_local_account(
            f.actor().await?,
            login("independent"),
            password(),
            deadline(),
        )
        .await?;
    let other = issued(f, "independent").await?;
    account_read(f, &other).await?;
    personal_page(f, &other).await?;
    directory(f, &other).await?;
    host_collection(f, &other, false).await?;
    host_collection(f, &other, true).await?;
    withdrawn_while_waiting(f).await?;
    Ok(())
}
