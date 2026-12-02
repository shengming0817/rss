//! Borrowed department facts; source comes only from the checked session origin.
use crate::auth_facts::DepartmentObservation;
use rss_identity_core::{
    InstanceId,
    account::AccountKey,
    department::{DepartmentSnapshot, DepartmentUnavailableReason},
    facts::FactSource,
};
use rss_request_context::Clock;
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DepartmentAccessError {
    #[error("authentication proof expired")]
    ProofExpired,
}

pub(crate) enum DepartmentFacts {
    Unavailable(DepartmentUnavailableReason),
    Available {
        source: FactSource,
        provider_config_version: i64,
        snapshot_id: Uuid,
        observed_at: i64,
        snapshot: DepartmentSnapshot,
    },
}
impl DepartmentFacts {
    pub(crate) fn new(snapshot: DepartmentObservation, source: FactSource, version: i64) -> Self {
        match snapshot {
            DepartmentObservation::Unavailable { reason } => Self::Unavailable(reason),
            DepartmentObservation::Available {
                snapshot_id,
                observed_at,
                snapshot,
            } => Self::Available {
                source,
                provider_config_version: version,
                snapshot_id,
                observed_at,
                snapshot,
            },
        }
    }
    pub(crate) fn view(
        &self,
        instance: InstanceId,
        account: AccountKey,
        proof: Instant,
        clock: &rss_request_context::SharedExecutionTimer,
    ) -> Result<VerifiedDepartmentSnapshot<'_>, DepartmentAccessError> {
        let now = clock.now();
        if now >= proof {
            return Err(DepartmentAccessError::ProofExpired);
        }
        Ok(match self {
            Self::Unavailable(reason) => VerifiedDepartmentSnapshot::Unavailable(*reason),
            Self::Available {
                source,
                provider_config_version,
                snapshot_id,
                observed_at,
                snapshot,
            } => VerifiedDepartmentSnapshot::Available(TrustedDepartmentSnapshot {
                clock: clock.clone(),
                instance,
                account,
                source,
                provider_config_version: *provider_config_version,
                snapshot_id: *snapshot_id,
                observed_at: *observed_at,
                snapshot,
                proof,
            }),
        })
    }
}

/// Only Available contains a component-issued snapshot, including explicit no-department.
pub enum VerifiedDepartmentSnapshot<'a> {
    Available(TrustedDepartmentSnapshot<'a>),
    Unavailable(DepartmentUnavailableReason),
}
/// Metadata identifies the login observation; value access checks the request proof.
/// A copied value or completed authorization remains the host's responsibility.
/// ```compile_fail
/// let fact: rss_identity_postgres::TrustedDepartmentSnapshot<'_> = serde_json::from_str("{}").unwrap();
/// ```
pub struct TrustedDepartmentSnapshot<'a> {
    clock: rss_request_context::SharedExecutionTimer,
    instance: InstanceId,
    account: AccountKey,
    source: &'a FactSource,
    provider_config_version: i64,
    snapshot_id: Uuid,
    observed_at: i64,
    snapshot: &'a DepartmentSnapshot,
    proof: Instant,
}
impl TrustedDepartmentSnapshot<'_> {
    pub fn instance(&self) -> InstanceId {
        self.instance
    }
    pub fn account(&self) -> AccountKey {
        self.account
    }
    pub fn provider_id(&self) -> Uuid {
        self.source.provider_id()
    }
    pub fn issuer(&self) -> &str {
        self.source.issuer()
    }
    pub fn provider_config_version(&self) -> i64 {
        self.provider_config_version
    }
    pub fn snapshot_id(&self) -> Uuid {
        self.snapshot_id
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    /// Access rechecks the request proof. Empty memberships explicitly mean unassigned.
    pub fn snapshot(&self) -> Result<&DepartmentSnapshot, DepartmentAccessError> {
        self.snapshot_at(self.clock.now())
    }
    fn snapshot_at(&self, now: Instant) -> Result<&DepartmentSnapshot, DepartmentAccessError> {
        if now >= self.proof {
            return Err(DepartmentAccessError::ProofExpired);
        }
        Ok(self.snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn account() -> AccountKey {
        AccountKey {
            tenant: rss_request_context::TenantId::parse("11111111-1111-4111-8111-111111111111")
                .unwrap(),
            principal: rss_identity_core::PrincipalId::generate(),
        }
    }
    #[test]
    #[allow(
        clippy::disallowed_methods,
        clippy::panic,
        clippy::unwrap_used,
        reason = "test fixture"
    )]
    #[allow(
        clippy::cognitive_complexity,
        reason = "test fixture and ordered assertions"
    )]
    fn assigned_and_absent_retained_views_require_live_proof() {
        let start = Instant::now();
        let proof = start + Duration::from_secs(600);
        let instance = InstanceId::generate();
        let account = account();
        for members in [serde_json::json!(["dept"]), serde_json::json!([])] {
            let snapshot = serde_json::from_value(serde_json::json!({"version":1,"sourceRevision":"r1",
                "nodes":[{"id":"dept","displayName":"Department","parentId":null}],"memberships":members})).unwrap();
            let absent = members.as_array().unwrap().is_empty();
            let facts = DepartmentFacts::Available {
                source: FactSource::new(Uuid::new_v4(), "https://idp.test".into()).unwrap(),
                provider_config_version: 1,
                snapshot_id: Uuid::new_v4(),
                observed_at: 100,
                snapshot,
            };
            let VerifiedDepartmentSnapshot::Available(view) = facts
                .view(instance, account, proof, &crate::test_time::at(start))
                .unwrap()
            else {
                panic!("available");
            };
            assert_eq!(
                view.snapshot_at(start).unwrap().memberships().is_empty(),
                absent
            );
            assert_eq!(view.instance(), instance);
            assert_eq!(view.account(), account);
            assert!(view.snapshot_at(proof - Duration::from_nanos(1)).is_ok());
            assert_eq!(
                view.snapshot_at(proof),
                Err(DepartmentAccessError::ProofExpired)
            );
            for earlier in [start + Duration::from_millis(500), proof] {
                let VerifiedDepartmentSnapshot::Available(view) = facts
                    .view(instance, account, earlier, &crate::test_time::at(start))
                    .unwrap()
                else {
                    panic!("available");
                };
                assert_eq!(
                    view.snapshot_at(earlier),
                    Err(DepartmentAccessError::ProofExpired)
                );
            }
        }
        for reason in [
            DepartmentUnavailableReason::LocalIdentity,
            DepartmentUnavailableReason::NotConfigured,
            DepartmentUnavailableReason::ClaimMissing,
        ] {
            let facts = DepartmentFacts::Unavailable(reason);
            assert!(
                matches!(facts.view(instance, account, proof, &crate::test_time::at(start)), Ok(VerifiedDepartmentSnapshot::Unavailable(r)) if r == reason)
            );
            assert!(matches!(
                facts.view(instance, account, proof, &crate::test_time::at(proof)),
                Err(DepartmentAccessError::ProofExpired)
            ));
        }
    }
}
