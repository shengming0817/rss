//! Public readers and mutations contend on the real fenced runtime connection.
use crate::{federation_support::secret, support::*};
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
            if context.operation() == ManagementOperation::ReadAccount {
                sqlx::query("SELECT pg_advisory_xact_lock_shared(3375,4)")
                    .execute(c)
                    .await
                    .map_err(|_| ManagementDenied)?;
            }
            Ok(result)
        })
    }
}

async fn account_read(f: &Fixture, other: &IssuedSession) -> anyhow::Result<()> {
    let guarded = Authority::connect_runtime(
        f.runtime.clone(),
        Arc::new(PasswordKdf::new(
            4usize.try_into()?,
            (128u64 * 1024 * 1024).try_into()?,
        )?),
        f.config(),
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

// Observe the completion of the actual tenant lock statement on this future, separately
// from policy admission, page execution, and the outer transaction acknowledgement.
async fn collection<T>(
    future: impl Future<Output = Result<T, AuthorityError>>,
) -> anyhow::Result<(T, std::time::Instant)> {
    use tracing::{
        Event, Subscriber,
        field::{Field, Visit},
        instrument::WithSubscriber,
    };
    use tracing_subscriber::{
        Layer,
        layer::{Context, SubscriberExt},
    };
    struct Match(bool);
    impl Visit for Match {
        fn record_debug(&mut self, field: &Field, v: &dyn std::fmt::Debug) {
            if matches!(field.name(), "db.statement" | "summary") {
                let q = format!("{v:?}");
                self.0 |= q.contains("identity_authority.tenants WHERE tenant_id=")
                    && q.contains("FOR UPDATE");
            }
        }
    }
    struct Observer(Arc<std::sync::OnceLock<std::time::Instant>>);
    impl<S: Subscriber> Layer<S> for Observer {
        fn on_event(&self, e: &Event<'_>, _: Context<'_, S>) {
            if e.metadata().target() == "sqlx::query" {
                let mut m = Match(false);
                e.record(&mut m);
                if m.0 {
                    self.0.get_or_init(|| Timer.now());
                }
            }
        }
    }
    let acquired = Arc::new(std::sync::OnceLock::new());
    let value = future
        .with_subscriber(tracing_subscriber::registry().with(Observer(acquired.clone())))
        .await?;
    Ok((
        value,
        *acquired
            .get()
            .ok_or_else(|| anyhow::anyhow!("missing collection lock completion"))?,
    ))
}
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
    let page = tokio::spawn(async move {
        collection(store.list_accounts(actor, query, None, deadline())).await
    });
    let reader = wait_for_blocked_backend(f, blocker).await?;
    let store = f.store.clone();
    let cookie = secret(other);
    let start = Timer.now();
    let auth = tokio::spawn(async move {
        store
            .authenticate_session(binding(tenant), cookie, deadline())
            .await
    });
    wait_for_blocked_backend(f, reader).await?;
    gate.commit().await?;
    let (page, acquired) = page.await??;
    let settled = Timer.now();
    assert_eq!(page.accounts.len(), 1);
    auth.await??;
    println!(
        "IDENTITY_CONTROL slow_directory collection_to_ack_us={} authentication_us={}",
        settled.duration_since(acquired).as_micros(),
        start.elapsed().as_micros()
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
    let reader = tokio::spawn(async move {
        collection(async move {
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
        })
        .await
    });
    let (reader_pid, admission) = admitted.await?;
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
    release
        .send(())
        .map_err(|_| anyhow::anyhow!("host transaction ended early"))?;
    let (_, acquired) = reader.await??;
    let settled = Timer.now();
    auth.await??;
    println!(
        "IDENTITY_CONTROL host_references={references} collection_to_ack_us={} admitted_to_ack_us={} authentication_us={}",
        settled.duration_since(acquired).as_micros(),
        settled.duration_since(admission).as_micros(),
        start.elapsed().as_micros()
    );
    assert!(!change.await??.enabled());
    Ok(())
}

async fn withdrawn_while_waiting(f: &Fixture) -> anyhow::Result<()> {
    use crate::federation_support as oidc;
    let fed = oidc::service(f);
    let provider = oidc::enabled(f, &fed).await?;
    let state = oidc::begin(f, &fed, &provider).await?;
    let session = oidc::issued(oidc::finish(&fed, state, "source-wait").await?);
    let proof = inspect(&f.store, f.key.tenant, &session).await?;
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
    let page = tokio::spawn(async move { store.list_sessions(proof, None, 1, deadline()).await });
    wait_for_blocked_backend(f, writer).await?;
    gate.commit().await?;
    disable.await??;
    assert!(matches!(page.await?, Err(AuthorityError::Rejected)));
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
