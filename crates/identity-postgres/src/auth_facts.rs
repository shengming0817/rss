//! The only persisted authentication-facts codec. Provider authority stays in Origin.
use crate::transaction::corrupt;
use rss_identity_core::{
    assurance::Assurance,
    department::{
        DepartmentSnapshot, DepartmentSnapshotClaim, DepartmentUnavailableReason,
        UpstreamDepartmentSnapshot,
    },
    facts::{FactSource, FactUnavailableReason},
    federation::{FederationError, UpstreamClaims},
    groups::{Groups, UpstreamGroups, VERSION},
};
use rss_transactional_messaging_postgres::PgError;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthenticationFacts {
    format_version: u32,
    pub provider_config_version: i64,
    pub assurance: Assurance,
    groups: Snapshot,
    pub(crate) department_snapshot: Box<DepartmentObservation>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Snapshot {
    Unavailable {
        reason: FactUnavailableReason,
    },
    Available {
        snapshot_id: Uuid,
        observed_at: i64,
        values: Vec<String>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DepartmentObservation {
    Unavailable {
        reason: DepartmentUnavailableReason,
    },
    Available {
        snapshot_id: Uuid,
        observed_at: i64,
        snapshot: DepartmentSnapshot,
    },
}
impl DepartmentObservation {
    fn collect(
        upstream: UpstreamDepartmentSnapshot,
        issued_at: i64,
        mapping: Option<&DepartmentSnapshotClaim>,
    ) -> Result<Self, FederationError> {
        let snapshot = match (upstream, mapping) {
            (UpstreamDepartmentSnapshot::NotConfigured, None) => {
                return Ok(Self::Unavailable {
                    reason: DepartmentUnavailableReason::NotConfigured,
                });
            }
            (UpstreamDepartmentSnapshot::Missing, Some(_)) => {
                return Ok(Self::Unavailable {
                    reason: DepartmentUnavailableReason::ClaimMissing,
                });
            }
            (UpstreamDepartmentSnapshot::Invalid, Some(_)) => {
                return Ok(Self::Unavailable {
                    reason: DepartmentUnavailableReason::InvalidClaim,
                });
            }
            (UpstreamDepartmentSnapshot::Present(snapshot), Some(_)) => snapshot,
            _ => return Err(FederationError::Claims),
        };
        Ok(Self::Available {
            snapshot_id: Uuid::new_v4(),
            observed_at: issued_at,
            snapshot,
        })
    }
    fn validate(&self) -> Result<(), PgError> {
        match self {
            Self::Unavailable {
                reason:
                    DepartmentUnavailableReason::NotConfigured
                    | DepartmentUnavailableReason::ClaimMissing
                    | DepartmentUnavailableReason::InvalidClaim,
            } => Ok(()),
            Self::Available {
                snapshot_id,
                observed_at,
                ..
            } if !snapshot_id.is_nil() && *observed_at > 0 => Ok(()),
            _ => Err(corrupt()),
        }
    }
}

impl AuthenticationFacts {
    pub fn collect(
        claims: UpstreamClaims,
        version: i64,
        department_snapshot: Option<&DepartmentSnapshotClaim>,
    ) -> Result<Self, FederationError> {
        claims.validate()?;
        if version < 1 {
            return Err(FederationError::Claims);
        }
        let groups = match claims.groups {
            UpstreamGroups::NotConfigured => Snapshot::Unavailable {
                reason: FactUnavailableReason::NotConfigured,
            },
            UpstreamGroups::Missing => Snapshot::Unavailable {
                reason: FactUnavailableReason::ClaimMissing,
            },
            UpstreamGroups::Present(values) => Snapshot::Available {
                snapshot_id: Uuid::new_v4(),
                observed_at: claims.issued_at,
                values,
            },
        };
        Ok(Self {
            format_version: 1,
            department_snapshot: Box::new(DepartmentObservation::collect(
                claims.department_snapshot,
                claims.issued_at,
                department_snapshot,
            )?),
            provider_config_version: version,
            assurance: claims.assurance,
            groups,
        })
    }
    pub fn read(row: &sqlx::postgres::PgRow) -> Result<Option<Self>, PgError> {
        let facts: Option<sqlx::types::Json<Self>> =
            row.try_get("auth_facts").map_err(|_| corrupt())?;
        facts.map(|facts| facts.0.checked()).transpose()
    }

    fn checked(self) -> Result<Self, PgError> {
        if self.format_version != 1 || self.provider_config_version < 1 {
            return Err(corrupt());
        }
        self.department_snapshot.validate()?;
        match &self.groups {
            Snapshot::Unavailable {
                reason: FactUnavailableReason::LocalIdentity,
            } => return Err(corrupt()),
            Snapshot::Available {
                snapshot_id,
                observed_at,
                values,
            } => {
                if snapshot_id.is_nil()
                    || *observed_at <= 0
                    || !rss_identity_core::groups::canonical_values(values)
                {
                    return Err(corrupt());
                }
            }
            Snapshot::Unavailable { .. } => {}
        }
        Ok(self)
    }
    pub fn into_views(
        self,
        source: FactSource,
    ) -> (Assurance, Groups, crate::department::DepartmentFacts) {
        let department = crate::department::DepartmentFacts::new(
            *self.department_snapshot,
            source.clone(),
            self.provider_config_version,
        );
        let groups = self.groups.project(source, self.provider_config_version);
        (self.assurance, groups, department)
    }
}

impl Snapshot {
    fn project(self, source: FactSource, version: i64) -> Groups {
        match self {
            Snapshot::Unavailable { reason } => Groups::unavailable(reason),
            Snapshot::Available {
                snapshot_id,
                observed_at,
                values,
            } => Groups::Available {
                version: VERSION,
                source,
                snapshot_id,
                provider_config_version: version,
                observed_at,
                values,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn claims(groups: UpstreamGroups) -> UpstreamClaims {
        UpstreamClaims {
            department_snapshot:
                rss_identity_core::department::UpstreamDepartmentSnapshot::NotConfigured,
            issuer: "https://idp.test".into(),
            subject: rss_identity_core::entra::ExternalSubject::Oidc("subject".into()),
            profile: rss_identity_core::profile::Profile::missing(),

            issued_at: 1000,
            expires_at: 1600,
            groups,
            assurance: Assurance::password(1000).unwrap(),
        }
    }
    fn decode(value: serde_json::Value) -> Result<AuthenticationFacts, PgError> {
        serde_json::from_value::<AuthenticationFacts>(value)
            .map_err(|_| corrupt())?
            .checked()
    }
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn projected(value: &serde_json::Value) -> Groups {
        let facts = decode(value.clone()).unwrap();
        facts
            .groups
            .project(source(), facts.provider_config_version)
    }
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn source() -> FactSource {
        FactSource::new(Uuid::new_v4(), "https://idp.test".into()).unwrap()
    }
    #[test]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn department_snapshot_is_required_in_stored_facts() {
        let facts =
            AuthenticationFacts::collect(claims(UpstreamGroups::NotConfigured), 1, None).unwrap();
        let value = serde_json::to_value(facts).unwrap();
        assert_eq!(value["format_version"], 1);
        assert_eq!(
            value["department_snapshot"],
            serde_json::json!({"status":"unavailable","reason":"not_configured"})
        );
        let mut missing = value;
        missing
            .as_object_mut()
            .unwrap()
            .remove("department_snapshot");
        assert!(decode(missing).is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn department_snapshot_is_closed_fixed_and_independent_of_groups() {
        let mapping = DepartmentSnapshotClaim::new("organization_snapshot".into()).unwrap();
        let snapshot: DepartmentSnapshot = serde_json::from_value(serde_json::json!({"version":1,"sourceRevision":"r1","nodes":[{"id":"dept","displayName":"Department","parentId":null}],"memberships":["dept"]})).unwrap();
        for department in [
            UpstreamDepartmentSnapshot::Present(snapshot),
            UpstreamDepartmentSnapshot::Missing,
            UpstreamDepartmentSnapshot::Invalid,
        ] {
            let mut claims = claims(UpstreamGroups::present(vec!["staff".into()]).unwrap());
            claims.department_snapshot = department;
            let facts = AuthenticationFacts::collect(claims.clone(), 1, Some(&mapping)).unwrap();
            let value = serde_json::to_value(&facts).unwrap();
            assert_eq!(value["groups"]["observed_at"], 1000);
            if !matches!(
                claims.department_snapshot,
                UpstreamDepartmentSnapshot::Present(_)
            ) {
                assert_eq!(
                    value["department_snapshot"],
                    serde_json::json!({"status":"unavailable","reason":if matches!(claims.department_snapshot, UpstreamDepartmentSnapshot::Missing) {"claim_missing"} else {"invalid_claim"}})
                );
            } else {
                assert_eq!(value["department_snapshot"]["observed_at"], 1000);
                for (key, bad) in [
                    ("snapshot", serde_json::json!(null)),
                    (
                        "snapshot",
                        serde_json::json!({"version":1,"sourceRevision":"r1","nodes":[],"memberships":[]}),
                    ),
                    ("assignment", serde_json::json!({"status":"no_department"})),
                    ("observed_at", serde_json::json!(0)),
                    ("snapshot_id", serde_json::json!(Uuid::nil())),
                ] {
                    let mut corrupted = value.clone();
                    corrupted["department_snapshot"][key] = bad;
                    assert!(decode(corrupted).is_err());
                }
            }
            let restored = decode(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(restored).unwrap(), value);
            assert!(AuthenticationFacts::collect(claims, 1, None).is_err());
        }
        let claims = claims(UpstreamGroups::NotConfigured);
        assert!(AuthenticationFacts::collect(claims, 1, Some(&mapping)).is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn snapshot_is_fixed_and_only_available_contains_values() {
        let facts =
            AuthenticationFacts::collect(claims(UpstreamGroups::present(vec![]).unwrap()), 2, None)
                .unwrap();
        let value = serde_json::to_value(&facts).unwrap();
        let restored = decode(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&restored).unwrap(), value);
        assert!(matches!(
            projected(&value),
            Groups::Available {
                observed_at: 1000,
                ..
            }
        ));
        for (groups, reason) in [
            (
                UpstreamGroups::NotConfigured,
                FactUnavailableReason::NotConfigured,
            ),
            (UpstreamGroups::Missing, FactUnavailableReason::ClaimMissing),
        ] {
            let facts = AuthenticationFacts::collect(claims(groups), 2, None).unwrap();
            assert_eq!(
                facts
                    .groups
                    .project(source(), facts.provider_config_version),
                Groups::unavailable(reason)
            );
        }
    }
    #[test]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn storage_rejects_invalid_fields_and_versions() {
        let facts =
            AuthenticationFacts::collect(claims(UpstreamGroups::present(vec![]).unwrap()), 2, None)
                .unwrap();
        let base = serde_json::to_value(facts).unwrap();
        for (key, value) in [
            ("format_version", serde_json::json!(2)),
            ("provider_config_version", serde_json::json!(0)),
            ("mapping_version", serde_json::json!(2)),
        ] {
            let mut input = base.clone();
            input[key] = value;
            assert!(decode(input).is_err());
        }
        for (key, value) in [
            ("status", serde_json::json!("invalid")),
            ("snapshot_id", serde_json::json!(Uuid::nil())),
            ("observed_at", serde_json::json!(0)),
            ("values", serde_json::json!(["b", "a"])),
        ] {
            let mut input = base.clone();
            input["groups"][key] = value;
            assert!(decode(input).is_err());
        }
        for reason in ["local_identity"] {
            let mut input = base.clone();
            input["groups"] = serde_json::json!({"status":"unavailable","reason":reason});
            assert!(decode(input).is_err());
        }
        assert!(decode(serde_json::json!({"groups":[],"mapping_version":2})).is_err());
    }
}
