//! Shared source and observation semantics for authentication facts, not authentication proofs.
use crate::ValidationError;
use serde::{Deserialize, Serialize};

pub fn acceptable_observation(observed_at: i64, now: i64, future_skew_seconds: u32) -> bool {
    observed_at > 0
        && now > 0
        && observed_at
            .checked_sub(now)
            .is_some_and(|ahead| ahead <= i64::from(future_skew_seconds))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactUnavailableReason {
    LocalIdentity,
    NotConfigured,
    ClaimMissing,
}

/// A structurally valid observation source. Only a component-issued session can
/// attest that this metadata describes verified authentication.
/// ```compile_fail
/// let source = rss_identity_core::facts::FactSource {
///     provider_id: uuid::Uuid::nil(), issuer: "https://idp.test".into(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FactSourceInput")]
pub struct FactSource {
    provider_id: uuid::Uuid,
    issuer: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactSourceInput {
    provider_id: uuid::Uuid,
    issuer: String,
}
impl FactSource {
    pub fn new(provider_id: uuid::Uuid, issuer: String) -> Result<Self, ValidationError> {
        if provider_id.is_nil() || !valid_issuer(&issuer) {
            return Err(ValidationError::InvalidValue);
        }
        Ok(Self {
            provider_id,
            issuer,
        })
    }
    pub fn provider_id(&self) -> uuid::Uuid {
        self.provider_id
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}
impl TryFrom<FactSourceInput> for FactSource {
    type Error = ValidationError;
    fn try_from(input: FactSourceInput) -> Result<Self, Self::Error> {
        Self::new(input.provider_id, input.issuer)
    }
}

fn valid_issuer(value: &str) -> bool {
    value.len() <= 2048
        && value.trim() == value
        && !value.chars().any(char::is_control)
        && url::Url::parse(value).is_ok_and(|u| {
            matches!(u.scheme(), "https" | "http")
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        })
}
