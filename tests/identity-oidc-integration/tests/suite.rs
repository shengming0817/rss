/* rss-ci
[[risk_group]]
id = "oidc.cache"
owner_package = "rss-identity-oidc"
namespace = "cases::cache"
test_inputs = ["tests/cases/cache.rs", "tests/cases/jwks_rotation.rs"]

[[risk_group]]
id = "oidc.entra"
owner_package = "rss-identity-oidc"
namespace = "cases::entra"
test_inputs = ["tests/cases/entra.rs"]
inputs = ["src/entra.rs"]

[[risk_group]]
id = "oidc.jwks_rotation"
owner_package = "rss-identity-oidc"
namespace = "cases::jwks_rotation"
test_inputs = ["tests/cases/jwks_rotation.rs"]

[[risk_group]]
id = "oidc.private_provider"
owner_package = "rss-identity-oidc"
namespace = "cases::private_provider"
test_inputs = ["tests/cases/private_provider.rs"]
*/
#[path = "../../fixtures/oidc_clock.rs"]
mod fixture_clock;
mod support;
mod cases {
    mod cache;
    mod entra;
    mod jwks_rotation;
    mod private_provider;
}
