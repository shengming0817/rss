use super::mapping::map_event;
use crate::{
    federation::{Action, FederationEvent},
    profiles::{ProfileEvent, ProfileSource},
    sessions::{SessionAction, SessionEvent},
    step_up::{AuthenticationAction, AuthenticationEvent},
    transaction::{AccountEvent, EventState, ProvisioningEvent, SecurityEvent},
};
use rss_contract::Timepoint;
use rss_identity_core::{
    InstanceId, SessionId, federation::ProviderId, session::AuthenticationSource,
};
use rss_request_context::TenantId;
use uuid::Uuid;

struct Case {
    event: SecurityEvent,
    id: &'static str,
    major: u32,
    schema: &'static [u8],
}

const INSTANCE: &str = "11111111-1111-4111-8111-111111111111";
const TENANT: &str = "22222222-2222-4222-8222-222222222222";

#[allow(clippy::unwrap_used, reason = "test fixture")]
fn cases() -> [Case; 6] {
    let principal = Uuid::from_u128(3);
    let actor = Uuid::from_u128(4);
    let account = || AccountEvent {
        action: "account_created",
        tenant: TENANT.into(),
        principal,
        actor: Some(actor),
        epoch: 9,
        state: EventState {
            enabled: true,
            member_active: true,
            membership_epoch: 2,
        },
    };
    [
        Case {
            event: SecurityEvent::Account(account()),
            id: "identity.account.security",
            major: 1,
            schema: include_bytes!("../security-event-v1.json"),
        },
        Case {
            event: SecurityEvent::Provisioned(ProvisioningEvent {
                account: account(),
                actor_tenant: "33333333-3333-4333-8333-333333333333".into(),
                actor_instance: INSTANCE.into(),
            }),
            id: "identity.account.provisioning",
            major: 1,
            schema: include_bytes!("../account-provisioning-v1.json"),
        },
        Case {
            event: SecurityEvent::Authentication(AuthenticationEvent {
                tenant: TENANT.into(),
                principal,
                action: AuthenticationAction::Verified,
            }),
            id: "identity.authentication.security",
            major: 1,
            schema: include_bytes!("../authentication-security-event-v1.json"),
        },
        Case {
            event: SecurityEvent::Profile(ProfileEvent {
                tenant: TENANT.into(),
                principal,
                actor: Some(actor),
                action: "local_updated",
                source: ProfileSource::IdentityLocal,
                snapshot_id: None,
                revision: Some(5),
                changed_fields: vec!["email"],
            }),
            id: "identity.profile.security",
            major: 1,
            schema: include_bytes!("../profile-security-event-v1.json"),
        },
        Case {
            event: SecurityEvent::Session(SessionEvent {
                tenant: TENANT.into(),
                principal,
                action: SessionAction::Created,
                session_id: SessionId::parse("44444444-4444-4444-8444-444444444444").unwrap(),
                replaced_session_id: None,
                source: AuthenticationSource::LocalPassword,
                epoch: 3,
            }),
            id: "identity.session.security",
            major: 1,
            schema: include_bytes!("../session-security-event-v1.json"),
        },
        Case {
            event: SecurityEvent::Federation(FederationEvent {
                tenant: TENANT.into(),
                principal: Some(principal),
                action: Action::Linked,
                provider_id: ProviderId::parse("55555555-5555-4555-8555-555555555555").unwrap(),
                config_version: 7,
                diagnostic: None,
            }),
            id: "identity.federation.security",
            major: 1,
            schema: include_bytes!("../federation-security-event-v1.json"),
        },
    ]
}

impl Case {
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn record(&self) -> rss_audit_core::PreparedAuditV1 {
        let instance = InstanceId::parse(INSTANCE).unwrap();
        let tenant = TenantId::parse(TENANT).unwrap();
        let occurred = Timepoint::try_from(100_i64).unwrap();
        let recorded = Timepoint::try_from(105_i64).unwrap();
        let event = map_event(instance, tenant, Uuid::from_u128(6), occurred, &self.event).unwrap();
        rss_audit_core::prepare(event, recorded).unwrap()
    }
}

// These fixed inputs pin each event contract and its canonical Audit projection.
#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
fn static_contracts_match_schema_bytes_and_canonical_records_across_batches() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    use std::{collections::BTreeMap, sync::Barrier, thread};

    let cases = cases();
    let golden: BTreeMap<&str, &str> =
        serde_json::from_str(include_str!("canonical-records.json")).unwrap();
    assert_eq!(golden.len(), cases.len());
    let expected = cases.each_ref().map(|case| {
        let bytes = STANDARD.decode(golden[case.id]).unwrap();
        let digest = format!("sha256:{:x}", Sha256::digest(case.schema));
        (bytes, digest)
    });

    let start = Barrier::new(2);
    let check_batch = |batch: [usize; 8]| {
        start.wait();
        for i in batch {
            let case = &cases[i];
            let record = case.record();
            let contract = record.identity().source().contract();
            assert_eq!(contract.id().as_str(), case.id);
            assert_eq!(contract.version().major(), case.major);
            assert_eq!(contract.schema_digest().as_str(), expected[i].1);
            assert_eq!(record.canonical_bytes(), expected[i].0, "{}", case.id);
        }
    };
    thread::scope(|threads| {
        threads.spawn(|| check_batch([0; 8]));
        threads.spawn(|| check_batch([0, 1, 2, 3, 4, 5, 0, 1]));
    });
}

#[test]
#[allow(clippy::unwrap_used, reason = "closed Identity event fixtures")]
fn identity_byte_bounds_and_reconciliation_batch() {
    use rss_identity_core::federation::{ProviderFailure, ProviderReason, ProviderStage};
    let largest_state = |account: &mut AccountEvent| {
        account.epoch = i64::MAX;
        account.state.membership_epoch = i64::MAX;
        account.state.enabled = false;
        account.state.member_active = false;
    };
    let mut all = cases();
    let instance = InstanceId::parse(INSTANCE).unwrap();
    let tenant = TenantId::parse(TENANT).unwrap();
    let time = Timepoint::try_from(100_i64).unwrap();
    let measure = |event: &SecurityEvent, id| {
        let mapped = map_event(instance, tenant, id, time, event).unwrap();
        let len = rss_audit_core::canonical_len(&mapped).unwrap();
        let prepared = rss_audit_core::prepare(mapped, time).unwrap();
        assert_eq!(len, prepared.canonical_bytes().len());
        prepared
    };
    let mut bounds = Vec::new();
    for case in &mut all {
        // UUIDs and timestamps are fixed width. Choose the largest admissible
        // action/actor/resource combination and longest JSON integer/boolean encodings.
        let bound = match &mut case.event {
            SecurityEvent::Account(e) => {
                largest_state(e);
                e.action = "password_recovered";
                e.actor = None;
                517
            }
            SecurityEvent::Provisioned(e) => {
                largest_state(&mut e.account);
                716
            }
            SecurityEvent::Authentication(e) => {
                e.action = AuthenticationAction::Registered;
                414
            }
            SecurityEvent::Profile(e) => {
                e.source = ProfileSource::Idp {
                    provider: ProviderId::parse(INSTANCE).unwrap(),
                };
                e.action = "observed";
                e.actor = None;
                e.snapshot_id = Some(Uuid::from_u128(9));
                e.revision = Some(i64::MAX);
                e.changed_fields = vec![
                    "displayName",
                    "username",
                    "email",
                    "emailVerified",
                    "extensions",
                    "maxAgeSeconds",
                ];
                // The mapper caps the array at six entries of <=13 ASCII bytes.
                663
            }
            SecurityEvent::Session(e) => {
                e.epoch = i64::MAX;
                e.replaced_session_id = Some(e.session_id);
                e.source = AuthenticationSource::LocalPassword;
                556
            }
            SecurityEvent::Federation(e) => {
                e.action = Action::ProviderTestFailed;
                e.config_version = i64::MAX;
                e.diagnostic = Some(ProviderFailure {
                    stage: ProviderStage::Discovery,
                    reason: ProviderReason::IssuerResponseUnsupported,
                });
                573
            }
        };
        let encoded = measure(&case.event, Uuid::from_u128(1))
            .canonical_bytes()
            .len();
        assert!(encoded <= bound, "{}: {encoded} > {bound}", case.id);
        bounds.push(bound);
    }
    assert_eq!(
        bounds.into_iter().max().unwrap() * crate::transaction::MAX_MUTATION_EVENTS,
        5728
    );
    // A real producer emits up to eight distinct system-driven provider updates.
    let records: Vec<_> = (1..=crate::transaction::MAX_MUTATION_EVENTS)
        .map(|n| {
            let id = Uuid::from_u128(n as u128);
            let e = SecurityEvent::Federation(FederationEvent {
                tenant: TENANT.into(),
                principal: None,
                action: Action::ProviderUpdated,
                provider_id: ProviderId::parse(&id.to_string()).unwrap(),
                config_version: i64::MAX,
                diagnostic: None,
            });
            measure(&e, id)
        })
        .collect();
    assert_eq!(
        records
            .iter()
            .map(|r| r.canonical_bytes().len())
            .sum::<usize>(),
        3936
    );
    let budget = rss_audit_postgres::WriteBudget::new(8, 1024 * 1024, 1024 * 1024).unwrap();
    budget.try_admit(&records).unwrap();
}
