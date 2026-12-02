/* rss-ci
[[risk_group]]
id = "identity.roles"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "roles"
test_inputs = ["tests/cases/roles.rs", "tests/support/service_login.rs"]

[[risk_group]]
id = "identity.sessions"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "sessions"
test_inputs = ["tests/cases/sessions.rs", "tests/cases/borrowed.rs", "tests/support/lock.rs", "tests/support/service_login.rs"]

[[risk_group]]
id = "identity.trust"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "trust"
test_inputs = ["tests/cases/trust.rs","tests/support/upstream.rs"]

[[risk_group]]
id = "identity.one_time"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "one_time"
test_inputs = ["tests/cases/one_time.rs", "tests/cases/webauthn.rs", "tests/support/service_login.rs","tests/support/upstream.rs"]

[[risk_group]]
id = "identity.provision"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "provision"
test_inputs = ["tests/support/provision.rs"]
inputs = ["src/provisioning.rs"]

[[risk_group]]
id = "identity.receipts"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "receipts"
test_inputs = ["tests/cases/receipts.rs", "tests/support/lock.rs"]
inputs = ["src/profiles/receipts.rs","src/profiles/replay_receipt.sql","src/profiles/receipt_capacity.sql","src/profiles/reclaim_receipts.sql","src/profiles/oldest_receipt.sql"]

[[risk_group]]
id = "identity.directory"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "directory"
test_inputs = ["tests/cases/directory.rs"]
inputs = ["src/account-directory.sql","src/account_directory/page.rs"]

[[risk_group]]
id = "identity.capacity"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "capacity"
test_inputs = ["tests/cases/capacity.rs"]

[[risk_group]]
id = "identity.credentials"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "credentials"
test_inputs = ["tests/cases/credentials.rs", "tests/support/service_login.rs","tests/support/upstream.rs"]

[[risk_group]]
id = "identity.federation_batches"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "federation_batches"
test_inputs = ["tests/cases/federation_batches.rs", "tests/support/lock.rs","tests/support/upstream.rs","tests/support/providers.rs"]

[[risk_group]]
id = "identity.federation_scale"
owner_package = "rss-identity-postgres"
owns_containers = true
namespace = "federation_scale"
test_inputs = ["tests/cases/federation_scale.rs","tests/support/upstream.rs","tests/support/providers.rs"]
role = "scale"
scale_inputs = ["src/federation.rs", "src/transaction.rs", "migrations/0001_authority.sql"]
workspace_inputs = ["crates/testkit/src/containers/postgres.rs"]
*/
#[path = "cases/capacity.rs"]
mod capacity;
#[path = "cases/credentials.rs"]
mod credentials;
#[path = "cases/directory.rs"]
mod directory;
#[path = "cases/federation_batches.rs"]
mod federation_batches;
#[path = "cases/federation_scale.rs"]
mod federation_scale;
#[path = "support/lock.rs"]
mod lock;
#[path = "cases/one_time.rs"]
mod one_time;
#[path = "support/providers.rs"]
mod providers;
#[path = "support/provision.rs"]
mod provisioning;
#[path = "cases/receipts.rs"]
mod receipts;
#[path = "cases/roles.rs"]
mod roles;
#[path = "support/service_login.rs"]
mod service_login;
#[path = "cases/sessions.rs"]
mod sessions;
mod support;
#[path = "cases/trust.rs"]
mod trust;
#[path = "support/upstream.rs"]
mod upstream;
mod provision {
    #[tokio::test]
    async fn account_host_marker_and_audit_settle_together() -> anyhow::Result<()> {
        crate::support::run(
            rss_audit_postgres::Integrity::Plain,
            None,
            crate::provisioning::settlement,
        )
        .await
    }
}
