#![allow(clippy::expect_used)]
// reason: deterministic in-memory fixtures must fail loudly on poisoned locks or script drift.

use rss_request_context::{Clock, Deadline, ExecutionTimer};
use rss_transactional_messaging::{outbox::OutboxFailure, transaction::LocalTxAttempt};
mod support;
#[path = "relay/worker.rs"]
mod worker;

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
use rss_request_context::TenantId;
use rss_transactional_messaging::error::{MessagingError, MessagingErrorKind};
use rss_transactional_messaging::message::{
    AuthoredMessageMetadata, ContractIdentity, MessageEnvelope, MessageId, MessageMetadata,
    MessageMetadataExtensions, MessageRoute, MessagingDomain,
};
use rss_transactional_messaging::observability::{
    TransactionalMessagingEmitter, TransactionalMessagingObservation,
    TransactionalMessagingRuntimePhase,
};
use rss_transactional_messaging::outbox::{
    OutboxClaimBatch, OutboxDisposition, OutboxLeaseStatus, OutboxRelayStore, OutboxSettlement,
    PendingMessage,
};
#[cfg(feature = "managed-runtime")]
use rss_transactional_messaging::policy::ShutdownBudget;
use rss_transactional_messaging::policy::{DeliveryBudget, OperationDeadline};
use rss_transactional_messaging::transport::{
    PublishFailure, PublishFailureKind, PublishFailureReason, PublishFailureStage, PublishOutcome,
    Publisher,
};
use rss_transactional_messaging_runtime::relay::{
    RelayConfig, RelayFailureKind, RelayWaitPolicy, RelayWorker, relay_once,
};
use rss_transactional_messaging_testkit::memory::{
    FakeClock, MemoryPublisher as ScriptedPublisher,
};
use support::{AdvancingTimer, ScriptedTimer};

struct Claim(PendingMessage<Vec<u8>>);

struct Store {
    claims: Mutex<Vec<Claim>>,
    lease: OutboxLeaseStatus,
    respect_limit: bool,
    claim_calls: AtomicUsize,
    extend_delay: Option<(FakeClock, Duration)>,
}

impl Store {
    fn new(lease: OutboxLeaseStatus) -> Self {
        Self {
            claims: Mutex::new(vec![Claim(message())]),
            lease,
            respect_limit: true,
            claim_calls: AtomicUsize::new(0),
            extend_delay: None,
        }
    }

    fn with_count(lease: OutboxLeaseStatus, count: usize) -> Self {
        Self {
            claims: Mutex::new(
                (0..count)
                    .map(|index| Claim(message_with_id(&format!("message-{index}"))))
                    .collect(),
            ),
            lease,
            respect_limit: true,
            claim_calls: AtomicUsize::new(0),
            extend_delay: None,
        }
    }

    fn over_returning(lease: OutboxLeaseStatus, count: usize) -> Self {
        let mut store = Self::with_count(lease, count);
        store.respect_limit = false;
        store
    }
}

impl OutboxRelayStore<Vec<u8>> for Store {
    fn delivery_budget(&self) -> DeliveryBudget {
        budget()
    }
    type Claim = Claim;
    type Recovery = rss_transactional_messaging::outbox::OutboxMessage;
    fn settlement_recovery(&self, claim: &Self::Claim, _: OutboxDisposition) -> Self::Recovery {
        rss_transactional_messaging::outbox::OutboxMessage::new(
            execution(fixture_tenant(), 1),
            &claim.0,
        )
    }
    type PublishReceipt = ();

    async fn claim_partition_heads(
        &self,
        _binding: rss_transactional_messaging::fence::ExecutionBinding,
        limit: NonZeroUsize,
        _deadline: OperationDeadline,
    ) -> LocalTxAttempt<OutboxClaimBatch<Self::Claim>, OutboxFailure> {
        let result: Result<_, MessagingError> = async {
            self.claim_calls.fetch_add(1, Ordering::SeqCst);
            let mut claims = self.claims.lock().expect("claim mutex");
            let count = if self.respect_limit {
                limit.get().min(claims.len())
            } else {
                claims.len()
            };
            // A misbehaving provider can construct a valid batch against a different limit.
            let provider_limit = if self.respect_limit {
                limit
            } else {
                NonZeroUsize::MAX
            };
            OutboxClaimBatch::try_from_provider(
                claims.drain(..count).collect(),
                provider_limit,
                rss_transactional_messaging::outbox::OutboxScanProgress::Complete,
            )
            .map_err(|error| MessagingError::new(MessagingErrorKind::Invariant, error))
        }
        .await;
        match result {
            Ok(value) => LocalTxAttempt::committed(value),
            Err(error) => {
                let fenced = error.kind() == MessagingErrorKind::OwnershipLost;
                let failure = OutboxFailure::new(error, vec![]);
                if fenced {
                    LocalTxAttempt::fenced(failure)
                } else {
                    LocalTxAttempt::not_started(failure)
                }
            }
        }
    }

    async fn extend(
        &self,
        _claim: &Self::Claim,
        _deadline: OperationDeadline,
    ) -> Result<OutboxLeaseStatus, MessagingError> {
        if let Some((clock, delay)) = &self.extend_delay {
            clock.advance(*delay).expect("fixture time fits");
        }
        Ok(self.lease)
    }

    fn message(claim: &Self::Claim) -> &PendingMessage<Vec<u8>> {
        &claim.0
    }

    async fn settle(
        &self,
        claim: Self::Claim,
        settlement: OutboxSettlement<Self::PublishReceipt>,
        _deadline: OperationDeadline,
    ) -> LocalTxAttempt<(), OutboxFailure> {
        let result: Result<_, MessagingError> = async {
            let disposition = settlement.disposition();
            if disposition == OutboxDisposition::Retry {
                self.claims.lock().expect("claim mutex").push(claim);
            }
            Ok(())
        }
        .await;
        match result {
            Ok(value) => LocalTxAttempt::committed(value),
            Err(error) => {
                let fenced = error.kind() == MessagingErrorKind::OwnershipLost;
                let failure = OutboxFailure::new(error, vec![]);
                if fenced {
                    LocalTxAttempt::fenced(failure)
                } else {
                    LocalTxAttempt::not_started(failure)
                }
            }
        }
    }
}

struct NoopEmitter;

impl TransactionalMessagingEmitter for NoopEmitter {
    fn emit(&self, _observation: TransactionalMessagingObservation) {}
}

struct RecordingEmitter(Arc<Mutex<Vec<TransactionalMessagingObservation>>>);

impl TransactionalMessagingEmitter for RecordingEmitter {
    fn emit(&self, observation: TransactionalMessagingObservation) {
        self.0.lock().expect("observations").push(observation);
    }
}

fn budget() -> DeliveryBudget {
    DeliveryBudget::new(
        Duration::from_secs(10),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .expect("budget")
}

fn limit() -> NonZeroUsize {
    NonZeroUsize::MIN
}

fn message() -> PendingMessage<Vec<u8>> {
    message_with_id("message-1")
}

fn message_with_id(id: &str) -> PendingMessage<Vec<u8>> {
    partitioned_message(id, None)
}

fn partitioned_message(id: &str, partition: Option<&str>) -> PendingMessage<Vec<u8>> {
    let tenant = TenantId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479").expect("tenant");
    let metadata = MessageMetadata::new(
        AuthoredMessageMetadata::new(
            tenant,
            Timepoint::try_from(1_700_000_000_i64).expect("time"),
            MessagingDomain::parse("orders").expect("domain"),
            MessageRoute::parse("orders.created").expect("route"),
            ContractIdentity::new(
                ContractId::parse("orders.created").expect("contract"),
                ContractVersion::from_major(1).expect("version"),
                SchemaDigest::parse(
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )
                .expect("schema"),
            ),
        ),
        MessageMetadataExtensions::new(
            None,
            partition.map(|key| {
                rss_transactional_messaging::message::PartitionKey::parse(key).expect("partition")
            }),
            None,
            BTreeMap::new(),
        ),
    );
    PendingMessage::new(MessageEnvelope::new(
        MessageId::parse(id).expect("id"),
        metadata,
        b"payload".to_vec(),
    ))
}

struct ConcurrentPublisher {
    active: AtomicUsize,
    peak: AtomicUsize,
    started: AtomicUsize,
    permits: tokio::sync::Semaphore,
}

impl ConcurrentPublisher {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            started: AtomicUsize::new(0),
            permits: tokio::sync::Semaphore::new(0),
        }
    }
}

impl Publisher<Vec<u8>> for ConcurrentPublisher {
    type Receipt = ();

    async fn publish(
        &self,
        _message: &MessageEnvelope<Vec<u8>>,
        _deadline: OperationDeadline,
    ) -> PublishOutcome<Self::Receipt> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        self.started.fetch_add(1, Ordering::SeqCst);
        let permit = self.permits.acquire().await.expect("semaphore open");
        permit.forget();
        self.active.fetch_sub(1, Ordering::SeqCst);
        PublishOutcome::Confirmed(())
    }
}

#[tokio::test]
async fn relay_once_dispatches_claimed_batch_concurrently_with_hard_limit() {
    let store = Arc::new(Store::with_count(
        OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        },
        2,
    ));
    let publisher = Arc::new(ConcurrentPublisher::new());
    let task = tokio::spawn({
        let store = Arc::clone(&store);
        let publisher = Arc::clone(&publisher);
        async move {
            relay_once(
                crate::execution(crate::fixture_tenant(), 1),
                store.as_ref(),
                publisher.as_ref(),
                &FakeClock::new(),
                &NoopEmitter,
                NonZeroUsize::new(2).expect("limit"),
            )
            .await
        }
    });

    tokio::time::timeout(Duration::from_secs(1), async {
        while publisher.started.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first window starts");
    assert_eq!(publisher.peak.load(Ordering::SeqCst), 2);
    assert_eq!(publisher.started.load(Ordering::SeqCst), 2);

    publisher.permits.add_permits(2);

    let report = task.await.expect("relay task").expect("relay batch");
    assert_eq!(report.claimed(), 2);
    assert_eq!(report.published(), 2);
    assert_eq!(publisher.peak.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn provider_cannot_return_more_claims_than_the_admitted_bound() {
    let store = Store::over_returning(
        OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        },
        3,
    );
    let publisher = ScriptedPublisher::new([]);

    let error = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &store,
        &publisher,
        &FakeClock::new(),
        &NoopEmitter,
        NonZeroUsize::new(2).expect("limit"),
    )
    .await
    .expect_err("provider over-return must fail closed");

    assert_eq!(error.failures()[0].kind(), MessagingErrorKind::Invariant);
    assert_eq!(
        error.failures()[0].operation(),
        rss_transactional_messaging_runtime::relay::RelayOperation::Claim
    );
    assert!(matches!(
        error.failures()[0].outcome(),
        RelayFailureKind::RejectedCommitted(_)
    ));
    assert_eq!(error.failures()[0].evidence().messages().len(), 2);
    assert!(publisher.message_ids().is_empty());
}

#[tokio::test]
async fn relay_deadline_overflow_emits_a_closed_failure_phase() {
    struct OverflowClock;
    impl Clock for OverflowClock {
        fn now(&self) -> std::time::Instant {
            support::last_instant()
        }
    }

    impl ExecutionTimer for OverflowClock {
        async fn sleep_until(&self, _deadline: Deadline) {
            std::future::pending().await
        }
    }

    let observations = Arc::new(Mutex::new(Vec::new()));
    let error = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &Store::new(OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        }),
        &ScriptedPublisher::new([]),
        &OverflowClock,
        &RecordingEmitter(Arc::clone(&observations)),
        limit(),
    )
    .await
    .expect_err("deadline must overflow");

    assert_eq!(error.failures()[0].kind(), MessagingErrorKind::Invariant);
    assert!(observations.lock().expect("observations").contains(
        &TransactionalMessagingObservation::RuntimeFailure {
            phase: TransactionalMessagingRuntimePhase::RelayDeadline,
            kind: MessagingErrorKind::Invariant,
        }
    ));
}

struct AuditedStore {
    claims: Mutex<Vec<Claim>>,
    events: Arc<Mutex<Vec<String>>>,
}

impl OutboxRelayStore<Vec<u8>> for AuditedStore {
    fn delivery_budget(&self) -> DeliveryBudget {
        budget()
    }
    type Claim = Claim;
    type Recovery = rss_transactional_messaging::outbox::OutboxMessage;
    fn settlement_recovery(&self, claim: &Self::Claim, _: OutboxDisposition) -> Self::Recovery {
        rss_transactional_messaging::outbox::OutboxMessage::new(
            execution(fixture_tenant(), 1),
            &claim.0,
        )
    }
    type PublishReceipt = ();

    async fn claim_partition_heads(
        &self,
        _binding: rss_transactional_messaging::fence::ExecutionBinding,
        limit: NonZeroUsize,
        _deadline: OperationDeadline,
    ) -> LocalTxAttempt<OutboxClaimBatch<Self::Claim>, OutboxFailure> {
        let result: Result<_, MessagingError> = async {
            let mut claims = self.claims.lock().expect("claims");
            let count = limit.get().min(claims.len());
            OutboxClaimBatch::try_from_provider(
                claims.drain(..count).collect(),
                limit,
                rss_transactional_messaging::outbox::OutboxScanProgress::Complete,
            )
            .map_err(|error| MessagingError::new(MessagingErrorKind::Invariant, error))
        }
        .await;
        match result {
            Ok(value) => LocalTxAttempt::committed(value),
            Err(error) => {
                let fenced = error.kind() == MessagingErrorKind::OwnershipLost;
                let failure = OutboxFailure::new(error, vec![]);
                if fenced {
                    LocalTxAttempt::fenced(failure)
                } else {
                    LocalTxAttempt::not_started(failure)
                }
            }
        }
    }

    async fn extend(
        &self,
        _claim: &Self::Claim,
        _deadline: OperationDeadline,
    ) -> Result<OutboxLeaseStatus, MessagingError> {
        Ok(OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        })
    }

    fn message(claim: &Self::Claim) -> &PendingMessage<Vec<u8>> {
        &claim.0
    }

    async fn settle(
        &self,
        claim: Self::Claim,
        _settlement: OutboxSettlement<Self::PublishReceipt>,
        _deadline: OperationDeadline,
    ) -> LocalTxAttempt<(), OutboxFailure> {
        let original = self.settlement_recovery(&claim, _settlement.disposition());
        let unknown = claim.0.message_id().as_str() == "message-1";
        let result: Result<_, MessagingError> = async {
            let id = claim.0.message_id().as_str().to_owned();
            self.events
                .lock()
                .expect("events")
                .push(format!("settle:{id}"));
            match id.as_str() {
                "message-0" => Err(MessagingError::new(
                    MessagingErrorKind::Invariant,
                    std::io::Error::other("first claim settlement failed"),
                )),
                "message-1" => Err(MessagingError::new(
                    MessagingErrorKind::Transient,
                    std::io::Error::other("second claim settlement failed"),
                )),
                _ => Ok(()),
            }
        }
        .await;
        match result {
            Ok(value) => LocalTxAttempt::committed(value),
            Err(error) => {
                let fenced = error.kind() == MessagingErrorKind::OwnershipLost;
                let failure = OutboxFailure::new(error, vec![original]);
                if fenced {
                    LocalTxAttempt::fenced(failure)
                } else if unknown {
                    LocalTxAttempt::commit_unknown(failure)
                } else {
                    LocalTxAttempt::not_started(failure)
                }
            }
        }
    }
}

struct AuditedPublisher(Arc<Mutex<Vec<String>>>);

impl Publisher<Vec<u8>> for AuditedPublisher {
    type Receipt = ();

    async fn publish(
        &self,
        message: &MessageEnvelope<Vec<u8>>,
        _deadline: OperationDeadline,
    ) -> PublishOutcome<Self::Receipt> {
        self.0
            .lock()
            .expect("events")
            .push(format!("publish:{}", message.id().as_str()));
        tokio::task::yield_now().await;
        PublishOutcome::Confirmed(())
    }
}

#[tokio::test]
async fn relay_drains_partial_failures_and_preserves_later_commit_unknown() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let observations = Arc::new(Mutex::new(Vec::new()));
    let store = AuditedStore {
        claims: Mutex::new(
            (0..3)
                .map(|index| Claim(message_with_id(&format!("message-{index}"))))
                .collect(),
        ),
        events: Arc::clone(&events),
    };
    let error = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &store,
        &AuditedPublisher(Arc::clone(&events)),
        &FakeClock::new(),
        &RecordingEmitter(Arc::clone(&observations)),
        NonZeroUsize::new(3).expect("non-zero"),
    )
    .await
    .expect_err("two settlements fail");

    assert_eq!(error.failures()[0].kind(), MessagingErrorKind::Invariant);
    assert_eq!(error.failures().len(), 2);
    assert!(matches!(
        error.failures()[1].outcome(),
        RelayFailureKind::Transaction(second) if second.as_attempt().fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true,
            |_| false
        )
    ));
    let events = events.lock().expect("events");
    for index in 0..3 {
        let publish = format!("publish:message-{index}");
        let settle = format!("settle:message-{index}");
        let publish_index = events
            .iter()
            .position(|event| event == &publish)
            .expect("publish");
        let settle_index = events
            .iter()
            .position(|event| event == &settle)
            .expect("settle");
        assert!(publish_index < settle_index, "{events:?}");
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| event.starts_with("settle:"))
            .count(),
        3,
        "all admitted claims must drain"
    );
    let observations = observations.lock().expect("observations");
    assert!(
        observations.contains(&TransactionalMessagingObservation::RuntimeFailure {
            phase: TransactionalMessagingRuntimePhase::RelaySettlement,
            kind: MessagingErrorKind::Invariant,
        })
    );
    assert!(
        observations.contains(&TransactionalMessagingObservation::RuntimeFailure {
            phase: TransactionalMessagingRuntimePhase::RelaySettlement,
            kind: MessagingErrorKind::Transient,
        })
    );
}

#[tokio::test]
async fn relay_shutdown_drains_the_active_batch_within_budget() {
    let publisher = Arc::new(ConcurrentPublisher::new());
    let worker = RelayWorker::<Vec<u8>, _, _, _, _>::new(
        Arc::new(Store::new(OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        })),
        Arc::clone(&publisher),
        Arc::new(FakeClock::new()),
        Arc::new(NoopEmitter),
        RelayConfig::new(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            RelayWaitPolicy {
                idle_scan_interval: Duration::from_millis(100),
                error_backoff: Duration::from_millis(200),
                ..RelayWaitPolicy::STANDARD
            },
        )
        .expect("config"),
    );
    let cancellation = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(worker.run(execution(fixture_tenant(), 1), cancellation.clone()));
    tokio::time::timeout(Duration::from_secs(1), async {
        while publisher.started.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("publish starts");

    let release = async {
        tokio::task::yield_now().await;
        publisher.permits.add_permits(1);
    };
    cancellation.cancel();
    let (result, ()) = tokio::join!(support::join_worker(task), release);
    result.expect("in-flight work drains");
}

#[cfg(feature = "managed-runtime")]
#[tokio::test]
async fn relay_worker_uses_runtime_token_and_reports_cancelled_status() {
    let worker = RelayWorker::<Vec<u8>, _, _, _, _>::new(
        Arc::new(Store::with_count(
            OutboxLeaseStatus::Held {
                delivery_remaining: None,
                remaining: Duration::from_secs(10),
            },
            0,
        )),
        Arc::new(ScriptedPublisher::new([])),
        Arc::new(FakeClock::new()),
        Arc::new(NoopEmitter),
        RelayConfig::new(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            RelayWaitPolicy {
                idle_scan_interval: Duration::from_millis(100),
                error_backoff: Duration::from_millis(200),
                ..RelayWaitPolicy::STANDARD
            },
        )
        .expect("config"),
    );
    let (registration, status, completion) = worker.into_registration(
        execution(fixture_tenant(), 1),
        "relay-test",
        ShutdownBudget::new(Duration::from_secs(1)).expect("shutdown budget"),
    );
    let mut stack = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(Duration::from_secs(2)).expect("total budget"),
        Arc::new(ShutdownTimer),
    )
    .expect("stack");
    let mut startup = stack.startup().expect("startup");
    let same_status = startup.stage_task_with_token(registration);
    assert_eq!(same_status.name(), status.name());
    startup.commit().finish();
    tokio::task::yield_now().await;
    assert!(status.is_running());

    let receipt = stack.shutdown().join().await.expect("shutdown");
    assert!(receipt.is_clean());
    completion
        .await
        .expect("typed completion")
        .expect("clean relay");
    assert_eq!(
        status.wait_stopped().await,
        rss_runtime::TaskExit::Cancelled
    );
}

#[tokio::test]
async fn relay_worker_retries_only_when_the_provider_was_not_invoked() {
    let store = Arc::new(Store::with_count(
        OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        },
        0,
    ));
    let worker = RelayWorker::<Vec<u8>, _, _, _, _>::new(
        Arc::clone(&store),
        Arc::new(ScriptedPublisher::new([])),
        Arc::new(ScriptedTimer::new([1, 2])),
        Arc::new(NoopEmitter),
        RelayConfig::new(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            RelayWaitPolicy {
                idle_scan_interval: Duration::from_millis(100),
                error_backoff: Duration::from_millis(200),
                ..RelayWaitPolicy::STANDARD
            },
        )
        .expect("config"),
    );
    let cancellation = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(worker.run(execution(fixture_tenant(), 1), cancellation.clone()));

    support::wait_for_count(&store.claim_calls, 1).await;
    assert!(!task.is_finished());
    cancellation.cancel();
    support::join_worker(task)
        .await
        .expect("graceful stop after known local timeout");
}

#[tokio::test]
async fn ambiguous_retry_reuses_the_persisted_message_id() {
    let store = Store::new(OutboxLeaseStatus::Held {
        delivery_remaining: None,
        remaining: Duration::from_secs(10),
    });
    let publisher = ScriptedPublisher::new([
        PublishOutcome::Ambiguous(PublishFailure::new(
            PublishFailureKind::Transient,
            PublishFailureStage::Confirm,
            PublishFailureReason::DeadlineElapsed,
        )),
        PublishOutcome::Confirmed(()),
    ]);

    let first = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &store,
        &publisher,
        &FakeClock::new(),
        &NoopEmitter,
        limit(),
    )
    .await
    .expect("first relay");
    let second = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &store,
        &publisher,
        &FakeClock::new(),
        &NoopEmitter,
        limit(),
    )
    .await
    .expect("second relay");

    assert_eq!(first.retried(), 1);
    assert_eq!(second.published(), 1);
    assert_eq!(
        publisher
            .message_ids()
            .iter()
            .map(MessageId::as_str)
            .collect::<Vec<_>>(),
        ["message-1", "message-1"]
    );
}

#[tokio::test]
async fn lost_lease_fences_before_publication() {
    let store = Store::new(OutboxLeaseStatus::Lost);
    let publisher = ScriptedPublisher::new([PublishOutcome::Confirmed(())]);
    let observations = Arc::new(Mutex::new(Vec::new()));

    let report = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &store,
        &publisher,
        &FakeClock::new(),
        &RecordingEmitter(Arc::clone(&observations)),
        limit(),
    )
    .await
    .expect("relay");

    assert_eq!(report.fenced(), 1);
    assert!(publisher.message_ids().is_empty());
    assert!(
        observations
            .lock()
            .expect("observations")
            .contains(&TransactionalMessagingObservation::RelayLeaseLost)
    );
}

#[tokio::test]
async fn publication_evidence_maps_to_the_complete_settlement_matrix() {
    let cases = [
        (PublishOutcome::Confirmed(()), (1, 0, 0)),
        (
            PublishOutcome::DefinitelyNotPublished(PublishFailure::new(
                PublishFailureKind::Transient,
                PublishFailureStage::Send,
                PublishFailureReason::TransportUnavailable,
            )),
            (0, 1, 0),
        ),
        (
            PublishOutcome::DefinitelyNotPublished(PublishFailure::new(
                PublishFailureKind::Permanent,
                PublishFailureStage::Encode,
                PublishFailureReason::InvalidMessage,
            )),
            (0, 0, 1),
        ),
        (
            PublishOutcome::Ambiguous(PublishFailure::new(
                PublishFailureKind::Transient,
                PublishFailureStage::Confirm,
                PublishFailureReason::DeadlineElapsed,
            )),
            (0, 1, 0),
        ),
    ];

    for (outcome, expected) in cases {
        let report = relay_once(
            crate::execution(crate::fixture_tenant(), 1),
            &Store::new(OutboxLeaseStatus::Held {
                delivery_remaining: None,
                remaining: Duration::from_secs(10),
            }),
            &ScriptedPublisher::new([outcome]),
            &FakeClock::new(),
            &NoopEmitter,
            limit(),
        )
        .await
        .expect("matrix case");
        assert_eq!(
            (report.published(), report.retried(), report.dead_lettered()),
            expected
        );
    }
}

#[tokio::test]
async fn delivery_window_controls_publication_without_consuming_settlement_budget() {
    for (window, expected) in [(Duration::ZERO, (0, 1)), (Duration::from_millis(1), (1, 0))] {
        let store = Store::new(OutboxLeaseStatus::Held {
            remaining: Duration::from_secs(120),
            delivery_remaining: Some(window),
        });
        let publisher = ScriptedPublisher::new([]);
        let report = relay_once(
            crate::execution(crate::fixture_tenant(), 1),
            &store,
            &publisher,
            &FakeClock::new(),
            &NoopEmitter,
            limit(),
        )
        .await
        .expect("valid lease must permit no-publish settlement");
        assert_eq!((report.retried(), report.dead_lettered()), expected);
        assert!(publisher.message_ids().is_empty());
    }
}

#[tokio::test]
async fn provider_elapsed_time_reduces_budgets_without_claiming_database_expiry() {
    for window in [
        Duration::from_millis(100),
        budget().required_budget() + Duration::from_millis(100),
    ] {
        let clock = FakeClock::new();
        let mut store = Store::new(OutboxLeaseStatus::Held {
            remaining: Duration::from_secs(60),
            delivery_remaining: Some(window),
        });
        store.extend_delay = Some((clock.clone(), Duration::from_millis(500)));
        let publisher = ScriptedPublisher::new([]);
        let report = relay_once(
            crate::execution(crate::fixture_tenant(), 1),
            &store,
            &publisher,
            &clock,
            &NoopEmitter,
            limit(),
        )
        .await
        .expect("retry retains settlement budget");
        assert_eq!(report.retried(), 1);
        assert_eq!(
            report.dead_lettered(),
            0,
            "only database-confirmed expiry is terminal"
        );
        assert!(publisher.message_ids().is_empty());
    }
}

#[tokio::test]
async fn insufficient_authoritative_lease_budget_retries_without_publish() {
    let store = Store::new(OutboxLeaseStatus::Held {
        delivery_remaining: None,
        remaining: budget().required_budget(),
    });
    let publisher = ScriptedPublisher::new([]);

    let report = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        &store,
        &publisher,
        &FakeClock::new(),
        &NoopEmitter,
        limit(),
    )
    .await
    .expect("relay");

    assert_eq!(report.retried(), 1);
    assert!(publisher.message_ids().is_empty());
}

#[tokio::test]
async fn exhausted_authoritative_lease_window_is_recoverable_not_invariant() {
    for remaining in [budget().safety_margin(), Duration::from_millis(500)] {
        let store = Store::new(OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining,
        });
        let publisher = ScriptedPublisher::new([]);

        let error = relay_once(
            crate::execution(crate::fixture_tenant(), 1),
            &store,
            &publisher,
            &FakeClock::new(),
            &NoopEmitter,
            limit(),
        )
        .await
        .expect_err("no provider-authoritative settlement window remains");

        assert_eq!(
            error.failures()[0].kind(),
            MessagingErrorKind::DeadlineElapsed
        );
        assert!(publisher.message_ids().is_empty());
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PendingRelayStage {
    Claim,
    Extend,
    Settle,
}

struct PendingStore {
    stage: Option<PendingRelayStage>,
    claims: Mutex<Vec<Claim>>,
    started: Arc<AtomicUsize>,
    settlements: Arc<Mutex<Vec<OutboxDisposition>>>,
}

impl PendingStore {
    fn new(stage: Option<PendingRelayStage>) -> Self {
        Self {
            stage,
            claims: Mutex::new(vec![Claim(message())]),
            started: Arc::new(AtomicUsize::new(0)),
            settlements: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl OutboxRelayStore<Vec<u8>> for PendingStore {
    fn delivery_budget(&self) -> DeliveryBudget {
        budget()
    }
    type Claim = Claim;
    type Recovery = rss_transactional_messaging::outbox::OutboxMessage;
    fn settlement_recovery(&self, claim: &Self::Claim, _: OutboxDisposition) -> Self::Recovery {
        rss_transactional_messaging::outbox::OutboxMessage::new(
            execution(fixture_tenant(), 1),
            &claim.0,
        )
    }
    type PublishReceipt = ();

    async fn claim_partition_heads(
        &self,
        _binding: rss_transactional_messaging::fence::ExecutionBinding,
        limit: NonZeroUsize,
        _deadline: OperationDeadline,
    ) -> LocalTxAttempt<OutboxClaimBatch<Self::Claim>, OutboxFailure> {
        let result: Result<_, MessagingError> = async {
            if self.stage == Some(PendingRelayStage::Claim) {
                self.started.fetch_add(1, Ordering::SeqCst);
                return std::future::pending().await;
            }
            let mut claims = self.claims.lock().expect("claims");
            let count = limit.get().min(claims.len());
            OutboxClaimBatch::try_from_provider(
                claims.drain(..count).collect(),
                limit,
                rss_transactional_messaging::outbox::OutboxScanProgress::Complete,
            )
            .map_err(|error| MessagingError::new(MessagingErrorKind::Invariant, error))
        }
        .await;
        match result {
            Ok(value) => LocalTxAttempt::committed(value),
            Err(error) => {
                let fenced = error.kind() == MessagingErrorKind::OwnershipLost;
                let failure = OutboxFailure::new(error, vec![]);
                if fenced {
                    LocalTxAttempt::fenced(failure)
                } else {
                    LocalTxAttempt::not_started(failure)
                }
            }
        }
    }

    async fn extend(
        &self,
        _claim: &Self::Claim,
        _deadline: OperationDeadline,
    ) -> Result<OutboxLeaseStatus, MessagingError> {
        if self.stage == Some(PendingRelayStage::Extend) {
            self.started.fetch_add(1, Ordering::SeqCst);
            return std::future::pending().await;
        }
        Ok(OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        })
    }

    fn message(claim: &Self::Claim) -> &PendingMessage<Vec<u8>> {
        &claim.0
    }

    async fn settle(
        &self,
        claim: Self::Claim,
        settlement: OutboxSettlement<Self::PublishReceipt>,
        _deadline: OperationDeadline,
    ) -> LocalTxAttempt<(), OutboxFailure> {
        let result: Result<_, MessagingError> = async {
            self.started.fetch_add(1, Ordering::SeqCst);
            if self.stage == Some(PendingRelayStage::Settle) {
                return std::future::pending().await;
            }
            let disposition = settlement.disposition();
            self.settlements
                .lock()
                .expect("settlements")
                .push(disposition);
            if disposition == OutboxDisposition::Retry {
                self.claims.lock().expect("claims").push(claim);
            }
            Ok(())
        }
        .await;
        match result {
            Ok(value) => LocalTxAttempt::committed(value),
            Err(error) => {
                let fenced = error.kind() == MessagingErrorKind::OwnershipLost;
                let failure = OutboxFailure::new(error, vec![]);
                if fenced {
                    LocalTxAttempt::fenced(failure)
                } else {
                    LocalTxAttempt::not_started(failure)
                }
            }
        }
    }
}

struct CountingPublisher {
    pending_first: bool,
    calls: Arc<AtomicUsize>,
    message_ids: Arc<Mutex<Vec<String>>>,
}

impl Publisher<Vec<u8>> for CountingPublisher {
    type Receipt = ();

    async fn publish(
        &self,
        message: &MessageEnvelope<Vec<u8>>,
        _deadline: OperationDeadline,
    ) -> PublishOutcome<Self::Receipt> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        self.message_ids
            .lock()
            .expect("message ids")
            .push(message.id().as_str().to_owned());
        if self.pending_first && call == 0 {
            return std::future::pending().await;
        }
        PublishOutcome::Confirmed(())
    }
}

#[tokio::test]
async fn never_ready_relay_provider_stages_are_bounded_and_stop_downstream_work() {
    for stage in [
        PendingRelayStage::Claim,
        PendingRelayStage::Extend,
        PendingRelayStage::Settle,
    ] {
        let timer = Arc::new(AdvancingTimer::new());
        let store = Arc::new(PendingStore::new(Some(stage)));
        let calls = Arc::new(AtomicUsize::new(0));
        let publisher = Arc::new(CountingPublisher {
            pending_first: false,
            calls: Arc::clone(&calls),
            message_ids: Arc::new(Mutex::new(Vec::new())),
        });
        let task = tokio::spawn({
            let timer = Arc::clone(&timer);
            let store = Arc::clone(&store);
            let publisher = Arc::clone(&publisher);
            async move {
                relay_once(
                    crate::execution(crate::fixture_tenant(), 1),
                    store.as_ref(),
                    publisher.as_ref(),
                    timer.as_ref(),
                    &NoopEmitter,
                    limit(),
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            support::wait_for_count(store.started.as_ref(), 1).await;
            timer.wait_registered(Duration::from_secs(1)).await;
        })
        .await
        .expect("pending relay stage starts");
        timer.advance(Duration::from_secs(1));
        let error = task
            .await
            .expect("relay task")
            .expect_err("deadline elapsed");
        assert_eq!(
            error.failures()[0].kind(),
            MessagingErrorKind::DeadlineElapsed
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            usize::from(stage == PendingRelayStage::Settle)
        );
        assert!(matches!(
            error.failures()[0].outcome(),
            rss_transactional_messaging_runtime::relay::RelayFailureKind::Unobserved(_)
        ));
        use rss_transactional_messaging_runtime::relay::RelayOperation;
        assert_eq!(
            error.failures()[0].operation(),
            match stage {
                PendingRelayStage::Claim => RelayOperation::Claim,
                PendingRelayStage::Extend => RelayOperation::Lease,
                PendingRelayStage::Settle =>
                    RelayOperation::Settlement(OutboxDisposition::Published),
            }
        );
        assert!(store.settlements.lock().expect("settlements").is_empty());
    }
}

#[tokio::test]
async fn publish_timeout_is_ambiguous_retry_and_reuses_the_same_message_id() {
    let timer = Arc::new(AdvancingTimer::new());
    let store = Arc::new(PendingStore::new(None));
    let calls = Arc::new(AtomicUsize::new(0));
    let message_ids = Arc::new(Mutex::new(Vec::new()));
    let publisher = Arc::new(CountingPublisher {
        pending_first: true,
        calls: Arc::clone(&calls),
        message_ids: Arc::clone(&message_ids),
    });
    let observations = Arc::new(Mutex::new(Vec::new()));
    let first = tokio::spawn({
        let timer = Arc::clone(&timer);
        let store = Arc::clone(&store);
        let publisher = Arc::clone(&publisher);
        let observations = Arc::clone(&observations);
        async move {
            relay_once(
                crate::execution(crate::fixture_tenant(), 1),
                store.as_ref(),
                publisher.as_ref(),
                timer.as_ref(),
                &RecordingEmitter(observations),
                limit(),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        support::wait_for_count(calls.as_ref(), 1).await;
        timer.wait_registered(Duration::from_secs(2)).await;
    })
    .await
    .expect("publish starts");
    timer.advance(Duration::from_secs(2));
    let first = first.await.expect("relay task").expect("ambiguous retry");
    assert_eq!(first.retried(), 1);
    assert_eq!(
        store.settlements.lock().expect("settlements").as_slice(),
        &[OutboxDisposition::Retry]
    );
    assert!(observations.lock().expect("observations").contains(
        &TransactionalMessagingObservation::OutboxPublishFailure {
            stage: PublishFailureStage::Confirm,
            reason: PublishFailureReason::DeadlineElapsed,
            ambiguous: true,
        }
    ));

    let second = relay_once(
        crate::execution(crate::fixture_tenant(), 1),
        store.as_ref(),
        publisher.as_ref(),
        timer.as_ref(),
        &NoopEmitter,
        limit(),
    )
    .await
    .expect("second relay");
    assert_eq!(second.published(), 1);
    assert_eq!(
        message_ids.lock().expect("message ids").as_slice(),
        ["message-1", "message-1"]
    );
}

#[tokio::test]
async fn directly_awaited_relay_accepts_borrowed_timer_and_stops_before_claim() {
    let timer = FakeClock::new();
    let store = Arc::new(Store::with_count(
        OutboxLeaseStatus::Held {
            delivery_remaining: None,
            remaining: Duration::from_secs(10),
        },
        1,
    ));
    let worker = RelayWorker::<Vec<u8>, _, _, _, _>::new(
        Arc::clone(&store),
        Arc::new(ScriptedPublisher::new([])),
        Arc::new(support::BorrowedTimer(&timer)),
        Arc::new(NoopEmitter),
        RelayConfig::new(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            RelayWaitPolicy {
                idle_scan_interval: Duration::from_millis(100),
                error_backoff: Duration::from_millis(200),
                ..RelayWaitPolicy::STANDARD
            },
        )
        .expect("config"),
    );
    let cancellation = tokio_util::sync::CancellationToken::new();
    cancellation.cancel();
    worker
        .run(execution(fixture_tenant(), 1), cancellation)
        .await
        .expect("cancelled relay");
    assert_eq!(store.claim_calls.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "managed-runtime")]
pub struct ShutdownTimer;
#[cfg(feature = "managed-runtime")]
impl rss_request_context::Clock for ShutdownTimer {
    #[allow(clippy::disallowed_methods)] // reason: this concrete test clock owns the Tokio time domain.
    fn now(&self) -> std::time::Instant {
        tokio::time::Instant::now().into_std()
    }
}
#[cfg(feature = "managed-runtime")]
impl rss_request_context::ExecutionTimer for ShutdownTimer {
    async fn sleep_until(&self, deadline: rss_request_context::Deadline) {
        tokio::task::unconstrained(tokio::time::sleep_until(deadline.instant().into())).await;
    }
}

#[test]
fn standard_relay_waits_and_positive_duration_validation() {
    let policy = RelayWaitPolicy::STANDARD;
    assert_eq!(policy.empty_pages_per_slice.get(), 8);
    assert_eq!(
        [
            policy.continuation_delay,
            policy.contention_delay,
            policy.idle_scan_interval,
            policy.error_backoff
        ],
        [Duration::from_millis(100); 4]
    );
    for invalid in [
        RelayWaitPolicy {
            continuation_delay: Duration::ZERO,
            ..policy
        },
        RelayWaitPolicy {
            contention_delay: Duration::ZERO,
            ..policy
        },
        RelayWaitPolicy {
            idle_scan_interval: Duration::ZERO,
            ..policy
        },
        RelayWaitPolicy {
            error_backoff: Duration::ZERO,
            ..policy
        },
    ] {
        assert!(RelayConfig::new(limit(), NonZeroUsize::MIN, invalid).is_err());
    }
}

#[allow(clippy::expect_used)] // reason: explicit fixture coordinates are validated before exercising the provider.
fn execution(
    tenant: rss_request_context::TenantId,
    epoch: i64,
) -> rss_transactional_messaging::fence::ExecutionBinding {
    use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
    ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).expect("fixture storage"),
        tenant,
        Epoch::new(epoch).expect("fixture epoch"),
    )
}

#[allow(clippy::expect_used)] // reason: independently selected fixture tenant, not envelope authority.
fn fixture_tenant() -> rss_request_context::TenantId {
    rss_request_context::TenantId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")
        .expect("fixture tenant")
}

#[cfg(feature = "managed-runtime")]
#[tokio::test]
async fn managed_relay_preserves_all_typed_terminal_failures() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(AuditedStore {
        claims: Mutex::new(
            (0..3)
                .map(|i| Claim(message_with_id(&format!("message-{i}"))))
                .collect(),
        ),
        events: events.clone(),
    });
    let worker = RelayWorker::new(
        store,
        Arc::new(AuditedPublisher(events)),
        Arc::new(FakeClock::new()),
        Arc::new(NoopEmitter),
        RelayConfig::new(
            NonZeroUsize::new(3).expect("limit"),
            NonZeroUsize::new(3).expect("capacity"),
            RelayWaitPolicy::STANDARD,
        )
        .expect("config"),
    );
    let (registration, status, completion) = worker.into_registration(
        execution(fixture_tenant(), 1),
        "typed-relay",
        ShutdownBudget::STANDARD,
    );
    let mut stack = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(Duration::from_secs(2)).expect("budget"),
        Arc::new(ShutdownTimer),
    )
    .expect("stack");
    let mut startup = stack.startup().expect("startup");
    startup.stage_task_with_token(registration);
    startup.commit().finish();
    let failure = tokio::time::timeout(Duration::from_secs(2), completion)
        .await
        .expect("terminal worker")
        .expect("completion channel")
        .expect_err("typed errors");
    assert_eq!(failure.failures().len(), 2);
    // The worker reports completion order; identify each result by its original message.
    let mut failures = failure.failures().iter().collect::<Vec<_>>();
    failures.sort_by_key(|failure| failure.evidence().messages()[0].id.as_str());
    for (i, failure) in failures.iter().enumerate() {
        assert_eq!(
            failure.evidence().messages()[0].id.as_str(),
            format!("message-{i}")
        );
        assert!(failure.recovery().is_some());
    }
    assert!(matches!(
        failures[1].outcome(),
        RelayFailureKind::Transaction(second) if second.as_attempt().fold(
            |_| false,
            |_| false,
            |_| false,
            |_| false,
            |_| true,
            |_| false
        )
    ));
    status.wait_stopped().await;
    let _receipt = stack.shutdown().join().await.expect("drained failed task");
}
