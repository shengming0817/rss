//! Database and ordinary service logins for one isolated Identity scenario.
use anyhow::{Context, Result};
use rss_audit_postgres::{Integrity, WriteBudget};
use rss_identity_core::{
    InstanceId, PrincipalId,
    account::{AccountKey, LoginKey, Password, PasswordKdf},
    federation::UpstreamOidc,
    session::{SessionPolicy, SessionSecret},
};
use rss_identity_postgres::*;
use rss_request_context::{Deadline, TenantId};
use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
use rss_transactional_messaging_postgres::{PgConfig, PgPassword, PgPrivateCa, PgRuntime};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{sync::Arc, time::Duration};

#[path = "../../../fixtures/pg_clock.rs"]
mod clock;
pub use clock::TestClock;

pub const A: &str = "11111111-1111-4111-8111-111111111111";
pub const B: &str = "22222222-2222-4222-8222-222222222222";
pub const RUNTIME: &str = "identity_runtime";

#[allow(clippy::expect_used, reason = "validated fixture value")]
pub fn password() -> Password {
    Password::new("correct horse battery staple".into()).expect("valid fixture password")
}
#[allow(clippy::expect_used, reason = "validated fixture value")]
pub fn login(name: &str) -> LoginKey {
    LoginKey::parse(name).expect("valid fixture login")
}
#[allow(clippy::expect_used, reason = "validated fixture value")]
pub fn source() -> AttemptSource {
    AttemptSource::parse("local-test").expect("valid fixture source")
}
#[allow(clippy::expect_used, reason = "validated fixture value")]
pub fn deadline() -> Deadline {
    Deadline::from_timeout(&TestClock, Duration::from_secs(30)).expect("bounded operation")
}
#[allow(clippy::expect_used, reason = "validated fixture value")]
fn storage() -> StorageIdentity {
    StorageIdentity::new([1; 16], [2; 16]).expect("fixture storage")
}
#[allow(clippy::expect_used, reason = "validated fixture value")]
pub fn binding(tenant: TenantId) -> ExecutionBinding {
    ExecutionBinding::new(storage(), tenant, Epoch::new(1).expect("nonzero epoch"))
}
#[allow(clippy::expect_used, reason = "validated fixture value")]
pub fn secret(issued: &IssuedSession) -> SessionSecret {
    SessionSecret::parse(issued.secret().expose().into()).expect("issued secret")
}

pub struct Manager(AccountKey);
impl Manager {
    pub fn for_account(key: AccountKey) -> Arc<Self> {
        Arc::new(Self(key))
    }
}
impl ManagementPolicy for Manager {
    fn authorize<'a>(
        &'a self,
        context: &'a ManagementContext<'a>,
        _: &'a mut sqlx::PgConnection,
    ) -> futures::future::BoxFuture<'a, Result<ReauthenticationRequirement, ManagementDenied>> {
        Box::pin(async move {
            if context.actor() == self.0 {
                Ok(ReauthenticationRequirement::None)
            } else {
                Err(ManagementDenied)
            }
        })
    }
}
pub struct Fixture {
    pub owner: PgPool,
    pub key: AccountKey,
    pub config: AuthorityConfig,
    pub runtime: Arc<PgRuntime>,
    pub store: Authority,
    pub kdf: Arc<PasswordKdf>,
    actor_secret: SessionSecret,
    pg: Arc<testkit::PgTlsFixture>,
}
impl Fixture {
    #[allow(
        clippy::cognitive_complexity,
        reason = "assemble service logins and Authority in dependency order"
    )]
    async fn start(
        pg: Arc<testkit::PgTlsFixture>,
        integrity: Integrity,
        oidc: Option<Arc<dyn UpstreamOidc>>,
    ) -> Result<Self> {
        let params = pg.params();
        let options = PgConnectOptions::new()
            .host(&params.host)
            .port(params.port)
            .username(&params.username)
            .password(&params.password)
            .database(&params.database)
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(pg.ca_pem().as_bytes().to_vec());
        let owner = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options)
            .await?;
        let instance = InstanceId::generate();
        let key = AccountKey {
            tenant: TenantId::parse(A)?,
            principal: PrincipalId::generate(),
        };
        let mut config = AuthorityConfig::new(
            instance,
            SessionPolicy::new(900, 14400)?,
            integrity.clone(),
            WriteBudget::new(8, 1024 * 1024, 1024 * 1024)?,
        )?;
        if let Some(upstream) = oidc {
            config = config.with_oidc(upstream);
        }
        install_database(&owner, instance, &integrity).await?;
        let kdf = Arc::new(PasswordKdf::new(
            4usize.try_into()?,
            (128u64 * 1024 * 1024).try_into()?,
        )?);
        let policy = Manager::for_account(key);
        let maintenance_runtime = runtime_as(&pg, "identity_maintenance", TestClock).await?;
        let maintenance = Authority::connect_maintenance(
            maintenance_runtime.clone(),
            kdf.clone(),
            config.clone(),
            binding(key.tenant),
            deadline(),
        )
        .await?;
        maintenance
            .initialize(
                binding(key.tenant),
                key,
                login("admin"),
                password(),
                deadline(),
            )
            .await?;
        maintenance_runtime.close().await;
        let runtime = runtime_as(&pg, RUNTIME, TestClock).await?;
        let store = Authority::connect_runtime(
            runtime.clone(),
            kdf.clone(),
            config.clone(),
            binding(key.tenant),
            policy,
            deadline(),
        )
        .await?;
        let issued = store
            .login_local(
                binding(key.tenant),
                login("admin"),
                password(),
                source(),
                None,
                deadline(),
            )
            .await?;
        Ok(Self {
            owner,
            key,
            kdf,
            config,
            runtime,
            store,
            actor_secret: secret(&issued),
            pg,
        })
    }
    pub async fn actor(&self) -> Result<AuthenticatedSession> {
        self.actor_on(&self.store, deadline()).await
    }
    pub async fn actor_on(
        &self,
        issuer: &Authority,
        cutoff: Deadline,
    ) -> Result<AuthenticatedSession> {
        Ok(issuer
            .inspect_session(
                binding(self.key.tenant),
                SessionSecret::parse(self.actor_secret.expose().into())?,
                cutoff,
            )
            .await?)
    }
    pub async fn runtime_as(&self, role: &str) -> Result<Arc<PgRuntime>> {
        self.runtime_with_timer(role, TestClock).await
    }
    pub async fn runtime_with_timer(
        &self,
        role: &str,
        timer: impl rss_request_context::ExecutionTimer + 'static,
    ) -> Result<Arc<PgRuntime>> {
        runtime_as(&self.pg, role, timer).await
    }
}
#[allow(
    clippy::cognitive_complexity,
    reason = "one fresh installation transaction in dependency order"
)]
async fn install_database(
    owner: &PgPool,
    instance: InstanceId,
    _integrity: &Integrity,
) -> Result<()> {
    let mut tx = owner.begin().await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN; CREATE ROLE identity_runtime LOGIN PASSWORD 'fixture-only'; CREATE ROLE identity_maintenance LOGIN PASSWORD 'fixture-only'; CREATE ROLE identity_audit_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; GRANT CREATE ON DATABASE rss_test TO identity_audit_owner").execute(&mut *tx).await?;
    sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
        .execute(&mut *tx)
        .await?;
    install(&mut tx, instance).await?;
    sqlx::query("SET LOCAL ROLE identity_audit_owner")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(rss_audit_postgres::MIGRATION_SQL)
        .execute(&mut *tx)
        .await?;
    #[cfg(feature = "ledger")]
    if matches!(_integrity, Integrity::Ledger(_)) {
        sqlx::raw_sql(rss_ledger_postgres::MIGRATION_SQL)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("RESET ROLE").execute(&mut *tx).await?;
    grant_profile(&mut tx, RUNTIME, AuthorityProfile::Runtime).await?;
    grant_profile(
        &mut tx,
        "identity_maintenance",
        AuthorityProfile::Maintenance,
    )
    .await?;
    #[cfg(feature = "ledger")]
    if matches!(_integrity, Integrity::Ledger(_)) {
        grant_ledger(&mut tx, "identity_runtime, identity_maintenance").await?;
    }
    sqlx::query("INSERT INTO rss_transactional_messaging.storage_lineage VALUES(true,$1,$2)")
        .bind([1u8; 16].as_slice())
        .bind([2u8; 16].as_slice())
        .execute(&mut *tx)
        .await?;
    for tenant in [A, B] {
        sqlx::query("INSERT INTO rss_transactional_messaging.tenant_epoch VALUES($1::uuid,1)")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}
#[cfg(feature = "ledger")]
pub async fn grant_ledger(c: &mut sqlx::PgConnection, trusted_roles: &'static str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("GRANT USAGE ON SCHEMA rss_ledger TO {trusted_roles}; GRANT SELECT ON ALL TABLES IN SCHEMA rss_ledger TO {trusted_roles}; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_ledger TO {trusted_roles}"))).execute(c).await?;
    Ok(())
}
async fn runtime_as(
    pg: &testkit::PgTlsFixture,
    role: &str,
    timer: impl rss_request_context::ExecutionTimer + 'static,
) -> Result<Arc<PgRuntime>> {
    let p = pg.params();
    Ok(Arc::new(
        PgRuntime::connect(
            PgConfig::new(
                &p.host,
                p.port,
                &p.database,
                role,
                PgPassword::new("fixture-only"),
                PgPrivateCa::from_pem(pg.ca_pem().as_bytes().to_vec())?,
            ),
            timer,
            storage(),
        )
        .await?,
    ))
}

pub async fn run(
    integrity: Integrity,
    oidc: Option<Arc<dyn UpstreamOidc>>,
    case: impl AsyncFnOnce(&Fixture) -> Result<()>,
) -> Result<()> {
    // Leave room for explicit teardown before the integration nextest watchdog (120s).
    let end = tokio::time::Instant::from_std(rss_request_context::Clock::now(&TestClock))
        + Duration::from_secs(100);
    use futures::FutureExt;
    let (pg, network) = tokio::time::timeout_at(end, async {
        let network = testkit::bridge_network("identity-authority").await?;
        let pg = testkit::postgres_tls(
            testkit::NetworkAttachment {
                network: network.name(),
                dns_name: "identity-pg",
            },
            testkit::PgTlsServerIdentity::MatchingHost,
        )
        .await?;

        anyhow::Ok((Arc::new(pg), network))
    })
    .await
    .context("Identity PG provider preparation timed out")??;
    let scenario = async {
        let f = tokio::time::timeout_at(end, Box::pin(Fixture::start(pg.clone(), integrity, oidc)))
            .await
            .context("Identity PG fixture preparation timed out")?
            .context("Identity PG fixture preparation")?;
        let result = tokio::time::timeout_at(end, Box::pin(case(&f)))
            .await
            .context("Identity PG behavior timed out")
            .and_then(|r| r.context("Identity PG behavior"));
        let pools = tokio::time::timeout(Duration::from_secs(3), async {
            f.runtime.close().await;
            f.owner.close().await;
        })
        .await;
        if pools.is_err() {
            anyhow::bail!("Identity PG pool cleanup timed out; scenario={result:?}");
        }
        result
    };
    let result = std::panic::AssertUnwindSafe(Box::pin(scenario))
        .catch_unwind()
        .await;
    let pg = Arc::try_unwrap(pg)
        .map_err(|_| anyhow::anyhow!("Identity PG fixture retained after scenario"))?;
    let cleanup = tokio::time::timeout(Duration::from_secs(15), pg.remove_with_network(network))
        .await
        .context("Identity PG physical cleanup timed out")
        .and_then(|r| r.context("Identity PG physical cleanup"));
    let behavior = match result {
        Err(panic) => {
            if let Err(error) = cleanup {
                eprintln!("{error:#}");
            }
            std::panic::resume_unwind(panic)
        }
        Ok(result) => result,
    };
    if let Err(error) = cleanup {
        anyhow::bail!("{error:#}; scenario={behavior:?}");
    }
    behavior
}
