//! Exercise Identity and its caller-owned transaction with the real role and provider.
use rss_audit_postgres::Integrity;
use rss_ledger::{Authenticator, KeyId};
use std::sync::Arc;
#[path = "support/federation.rs"]
mod federation_support;
mod support;
mod cases {
    pub mod account_directory;
    pub mod capacity;
    pub mod federation;
    pub mod federation_cost;
    pub mod locks;
    pub mod one_time;
    pub mod platform_page;
    pub mod provisioning;
    pub mod receipts;
    pub mod roles;
    pub mod sessions;
    pub mod shared_logins;
    pub mod transactions;
    pub mod web_credentials;
}

async fn postgres() -> anyhow::Result<(testkit::BridgeNetwork, testkit::PgTlsFixture)> {
    let network = testkit::bridge_network("identity-postgres").await?;
    let pg = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "identity-pg",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    Ok((network, pg))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_roles_sessions_and_transactions() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::roles::roles(&f).await?;
    cases::roles::quoted_personnel_reader(&f).await?;
    cases::roles::check_delegation(&f).await?;
    cases::roles::capacity_definer(&f).await?;
    cases::sessions::rotation(&f).await?;
    cases::sessions::audit_settlement(&f, false).await?;
    cases::web_credentials::run(&f).await?;
    cases::transactions::borrowed(&f).await?;
    cases::one_time::webauthn(&f).await?;
    cases::federation::state_once(&f).await?;
    cases::federation::session_summary(&f).await?;
    cases::platform_page::run(&f).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_federated_credential_maintenance() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::federation::credential_maintenance(&f).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_step_up_and_provisioning() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::federation::step_up(&f).await?;
    cases::provisioning::provisioning(&f, false).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_federation_cost() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::federation_cost::run(&f).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_account_directory() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::account_directory::run(&f).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_capacity() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::capacity::run(&f).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_ledger_audit_and_provisioning() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let ledger = Integrity::Ledger(Arc::new(Authenticator::new(
        KeyId::parse("identity-fixture")?,
        vec![7; 32],
    )?));
    let f = support::Fixture::new(&pg, ledger).await?;
    f.bootstrap().await?;
    cases::sessions::audit_settlement(&f, true).await?;
    cases::provisioning::provisioning(&f, true).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_shared_logins() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::shared_logins::run(&f).await?;
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_profile_receipts() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    use cases::receipts::*;
    admission_after_quota_changes_and_concurrent_reclamation(&pg).await?;
    receipt_visibility_expiry_and_uncertain_writes(&pg).await?;
    receipt_lookup_keeps_original_proof_deadline_while_waiting(&pg).await?;
    concurrent_accounts_share_one_operation_id_namespace(&pg).await?;
    receipt_write_deadline_covers_receipt_insert_wait(&pg).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_session_locks() -> anyhow::Result<()> {
    let (_network, pg) = postgres().await?;
    let f = support::Fixture::new(&pg, Integrity::Plain).await?;
    f.bootstrap().await?;
    cases::locks::run(&f).await?;
    f.close().await;
    Ok(())
}
