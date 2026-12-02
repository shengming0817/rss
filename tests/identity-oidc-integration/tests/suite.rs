/* rss-ci
[[risk_group]]
id = "oidc.cache"
owner_package = "rss-identity-oidc"
namespace = "cases::cache"

[[risk_group]]
id = "oidc.entra"
owner_package = "rss-identity-oidc"
namespace = "cases::entra"
inputs = ["src/entra.rs"]

[[risk_group]]
id = "oidc.jwks_rotation"
owner_package = "rss-identity-oidc"
namespace = "cases::jwks_rotation"

[[risk_group]]
id = "oidc.private_provider"
owner_package = "rss-identity-oidc"
namespace = "cases::private_provider"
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
