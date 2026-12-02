use rss_identity_core::department::{DepartmentId, DepartmentSnapshotClaim};
use rss_identity_core::federation::{ClaimMapping, ProviderSettings, ProviderSettingsInput};
use serde_json::json;

#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
fn department_ids_are_exact_bounded_and_never_display_name_normalized() {
    for value in ["engineering", "Engineering", "工程", "dept/a"] {
        assert_eq!(DepartmentId::new(value.into()).unwrap().as_str(), value);
    }
    for value in [
        "".into(),
        " a".into(),
        "a ".into(),
        "a\nb".into(),
        "\u{2003}".into(),
        "x".repeat(257),
        "界".repeat(86),
    ] {
        assert!(DepartmentId::new(value).is_err());
    }
    assert!(DepartmentId::new("x".repeat(256)).is_ok());
    assert!(DepartmentId::new("界".repeat(85)).is_ok());
    assert!(serde_json::from_value::<DepartmentId>(json!(" bad")).is_err());
}

#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
#[allow(
    clippy::cognitive_complexity,
    reason = "test fixture and ordered assertions"
)]
fn department_mapping_selects_a_validated_claim() {
    let mapping = DepartmentSnapshotClaim::new("organization_snapshot".into()).unwrap();
    assert_eq!(mapping.claim(), "organization_snapshot");
    assert_eq!(
        serde_json::to_value(&mapping).unwrap(),
        json!({"claim":"organization_snapshot"})
    );
    assert_eq!(
        serde_json::from_value::<DepartmentSnapshotClaim>(json!({"claim":"organization_snapshot"}))
            .unwrap(),
        mapping
    );
    for claim in [
        "",
        "department.name",
        "email",
        "sub",
        "sid",
        "iat",
        "name",
        "preferred_username",
        "phone_number",
    ] {
        assert!(DepartmentSnapshotClaim::new(claim.into()).is_err());
    }
    for value in [
        json!({}),
        json!({"claim":"email"}),
        json!({"claim":"organization_snapshot","other":true}),
    ] {
        assert!(serde_json::from_value::<DepartmentSnapshotClaim>(value).is_err());
    }
}

#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
fn department_mapping_cannot_reuse_extension_or_group_claims() {
    for (extensions_claim, groups) in [(Some("custom".into()), None), (None, Some("custom".into()))]
    {
        assert!(
            ProviderSettings::try_from(ProviderSettingsInput {
                issuer: "https://idp.test".into(),
                client_id: "client".into(),
                redirect_uri: "https://host.test/api/v1/identity/oidc/callback".into(),
                scopes: vec!["openid".into()],
                jit: false,
                claims: ClaimMapping {
                    subject: rss_identity_core::entra::SubjectMapping::Oidc,
                    profile: rss_identity_core::profile::ProfileSettings {
                        extensions_claim,
                        max_age_seconds: 14400
                    },
                    groups,
                    department_snapshot: Some(
                        DepartmentSnapshotClaim::new("custom".into()).unwrap()
                    )
                },
            })
            .is_err()
        );
    }
}

#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
fn typed_adapters_construct_validated_snapshots_without_json() {
    use rss_identity_core::department::{DepartmentNode, DepartmentSnapshot};
    let id = DepartmentId::new("root".into()).unwrap();
    assert!(DepartmentNode::new(id.clone(), " bad".into(), None).is_err());
    let root = DepartmentNode::new(id.clone(), "Company".into(), None).unwrap();
    assert!(DepartmentSnapshot::new("revision".into(), vec![], vec![]).is_err());
    assert!(
        DepartmentSnapshot::new(
            "revision".into(),
            vec![root.clone()],
            vec![DepartmentId::new("unknown".into()).unwrap()]
        )
        .is_err()
    );
    let snapshot = DepartmentSnapshot::new("revision".into(), vec![root], vec![id]).unwrap();
    assert_eq!(snapshot.nodes().len(), 1);
    let encoded = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(encoded["version"], 1);
    assert_eq!(
        serde_json::from_value::<DepartmentSnapshot>(encoded).unwrap(),
        snapshot
    );
}

#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
fn department_debug_redacts_assertion_payloads() {
    use rss_identity_core::department::{
        DepartmentNode, DepartmentSnapshot, UpstreamDepartmentSnapshot,
    };
    let node = DepartmentNode::new(
        DepartmentId::new("secret-code".into()).unwrap(),
        "Secret Department".into(),
        None,
    )
    .unwrap();
    let snapshot =
        DepartmentSnapshot::new("secret-revision".into(), vec![node.clone()], vec![]).unwrap();
    for output in [
        format!("{node:?}"),
        format!("{snapshot:?}"),
        format!("{:?}", UpstreamDepartmentSnapshot::Present(snapshot)),
    ] {
        for secret in ["secret-code", "Secret Department", "secret-revision"] {
            assert!(!output.contains(secret), "Debug leaked assertion payload");
        }
    }
}
