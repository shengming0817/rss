//! Login group observations borrowed only while the request proof is live.
use crate::transaction::corrupt;
use rss_identity_core::{
    facts::{FactSource, FactUnavailableReason},
    groups::Groups,
};
use rss_request_context::Clock;
use rss_transactional_messaging_postgres::PgError;
use std::time::Instant;

/// Group access requires a live authentication proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupAccessError {
    #[error("authentication proof expired")]
    ProofExpired,
}

pub(crate) struct GroupFacts {
    facts: Groups,
}
impl GroupFacts {
    pub(crate) fn new(facts: Groups) -> Result<Self, PgError> {
        if !facts.structurally_valid() {
            return Err(corrupt());
        }
        Ok(Self { facts })
    }
    pub(crate) fn view(
        &self,
        proof: Instant,
        clock: &rss_request_context::SharedExecutionTimer,
    ) -> Result<VerifiedGroups<'_>, GroupAccessError> {
        let now = clock.now();
        if now >= proof {
            return Err(GroupAccessError::ProofExpired);
        }
        Ok(match &self.facts {
            Groups::Unavailable { reason, .. } => VerifiedGroups::Unavailable(*reason),
            Groups::Available {
                source,
                snapshot_id,
                provider_config_version,
                observed_at,
                values,
                ..
            } => VerifiedGroups::Available(TrustedGroups {
                clock: clock.clone(),
                source,
                snapshot_id: *snapshot_id,
                provider_config_version: *provider_config_version,
                observed_at: *observed_at,
                values,
                proof,
            }),
        })
    }
}

/// Groups are borrowed from a checked identity; there is no standalone proof constructor.
pub enum VerifiedGroups<'a> {
    Available(TrustedGroups<'a>),
    Unavailable(FactUnavailableReason),
}
/// Every values access checks the request proof, even if this wrapper was retained.
/// Metadata describes the snapshot; it does not grant authorization.
/// A previously copied value or authorization decision remains the host's responsibility.
/// ```compile_fail
/// let groups: rss_identity_postgres::TrustedGroups<'_> = serde_json::from_str("{}").unwrap();
/// ```
pub struct TrustedGroups<'a> {
    clock: rss_request_context::SharedExecutionTimer,
    source: &'a FactSource,
    snapshot_id: uuid::Uuid,
    provider_config_version: i64,
    observed_at: i64,
    values: &'a [String],
    proof: Instant,
}
impl TrustedGroups<'_> {
    pub fn source(&self) -> &FactSource {
        self.source
    }
    pub fn snapshot_id(&self) -> uuid::Uuid {
        self.snapshot_id
    }
    pub fn provider_config_version(&self) -> i64 {
        self.provider_config_version
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn values(&self) -> Result<&[String], GroupAccessError> {
        self.values_at(self.clock.now())
    }
    fn values_at(&self, now: Instant) -> Result<&[String], GroupAccessError> {
        if now >= self.proof {
            return Err(GroupAccessError::ProofExpired);
        }
        Ok(self.values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    #[allow(
        clippy::disallowed_methods,
        clippy::panic,
        clippy::unwrap_used,
        reason = "test fixture"
    )]
    fn retained_values_require_a_live_proof() {
        let start = Instant::now();
        let proof = start + Duration::from_secs(600);
        for values in [vec![], vec!["staff".into()]] {
            let facts = GroupFacts::new(Groups::Available {
                version: 1,
                source: FactSource::new(uuid::Uuid::new_v4(), "https://issuer.test".into())
                    .unwrap(),
                snapshot_id: uuid::Uuid::new_v4(),
                provider_config_version: 1,
                observed_at: 100,
                values: values.clone(),
            })
            .unwrap();
            let VerifiedGroups::Available(groups) =
                facts.view(proof, &crate::test_time::at(start)).unwrap()
            else {
                panic!("available");
            };
            assert_eq!(
                groups.values_at(proof - Duration::from_nanos(1)),
                Ok(values.as_slice())
            );
            assert_eq!(groups.values_at(proof), Err(GroupAccessError::ProofExpired));
            assert!(matches!(
                facts.view(proof, &crate::test_time::at(proof)),
                Err(GroupAccessError::ProofExpired)
            ));
        }
    }
    #[test]
    #[allow(clippy::disallowed_methods, reason = "test fixture")]
    fn unavailable_is_not_promoted_and_still_requires_live_proof() {
        let start = Instant::now();
        let proof = start + Duration::from_secs(10);
        for reason in [
            FactUnavailableReason::LocalIdentity,
            FactUnavailableReason::NotConfigured,
            FactUnavailableReason::ClaimMissing,
        ] {
            let facts = GroupFacts {
                facts: Groups::unavailable(reason),
            };
            assert!(
                matches!(facts.view(proof, &crate::test_time::at(proof - Duration::from_nanos(1))), Ok(VerifiedGroups::Unavailable(r)) if r == reason)
            );
            assert!(matches!(
                facts.view(proof, &crate::test_time::at(proof)),
                Err(GroupAccessError::ProofExpired)
            ));
        }
    }
}
