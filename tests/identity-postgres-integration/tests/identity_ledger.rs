/* rss-ci
[[risk_group]]
id = "identity.ledger_provision"
owner_package = "rss-identity-postgres"
owns_containers = true
features = ["ledger"]
test_inputs = ["tests/support/provision.rs"]
*/
#[path = "support/provision.rs"]
mod provisioning;
mod support;
#[tokio::test]
async fn provisioning_settles_chain_head_with_audit_and_account() -> anyhow::Result<()> {
    let authenticator =
        rss_ledger::Authenticator::new(rss_ledger::KeyId::parse("identity-pg")?, vec![7; 32])?;
    support::run(
        rss_audit_postgres::Integrity::Ledger(std::sync::Arc::new(authenticator)),
        None,
        provisioning::settlement,
    )
    .await
}
