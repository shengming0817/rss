//! Bounded outbox relay execution and caller-driven worker ownership.
mod failure;
pub use failure::{RelayFailure, RelayFailureKind, RelayFailures, RelayOperation};

use rss_request_context::{Deadline, ExecutionTimer};
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt as _;
use futures::stream::{self, FuturesUnordered, StreamExt as _};
use rss_transactional_messaging::error::{MessagingError, MessagingErrorKind};
use rss_transactional_messaging::fence::ExecutionBinding;
use rss_transactional_messaging::observability::{
    TransactionalMessagingDisposition, TransactionalMessagingEmitter,
    TransactionalMessagingObservation, TransactionalMessagingRelayPhase,
    TransactionalMessagingRuntimePhase,
};
use rss_transactional_messaging::outbox::{
    OutboxClaimBatch, OutboxDisposition, OutboxFailure, OutboxLeaseStatus, OutboxMessage,
    OutboxRelayStore, OutboxScanProgress, OutboxSettlement,
};
use rss_transactional_messaging::policy::{DeliveryBudget, within};
use rss_transactional_messaging::transport::{
    PublishFailure, PublishFailureKind, PublishFailureReason, PublishFailureStage, PublishOutcome,
    Publisher,
};

/// One terminal worker result from managed registration. A closed channel means the task did
/// not return normally (for example forced termination), never successful settlement.
pub type RelayCompletion<R> = tokio::sync::oneshot::Receiver<Result<(), RelayFailures<R>>>;

/// Host-selected scheduling of empty scans and recoverable failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayWaitPolicy {
    /// Maximum consecutive empty Continue pages before a timed yield.
    pub empty_pages_per_slice: NonZeroUsize,
    /// Pause after a full slice of empty Continue pages.
    pub continuation_delay: Duration,
    /// Pause immediately after an empty RetryLater (contended scan).
    pub contention_delay: Duration,
    /// Pause after an empty Complete scan, interruptible by local completion.
    pub idle_scan_interval: Duration,
    /// Minimum pause following a recoverable error.
    pub error_backoff: Duration,
}

impl RelayWaitPolicy {
    /// Scan eight empty pages per slice and wait 100 milliseconds for each kind of pause.
    pub const STANDARD: Self = Self {
        empty_pages_per_slice: NonZeroUsize::MIN.saturating_add(7),
        continuation_delay: Duration::from_millis(100),
        contention_delay: Duration::from_millis(100),
        idle_scan_interval: Duration::from_millis(100),
        error_backoff: Duration::from_millis(100),
    };

    fn delays(self) -> [Duration; 4] {
        [
            self.continuation_delay,
            self.contention_delay,
            self.idle_scan_interval,
            self.error_backoff,
        ]
    }
}

/// A zero scheduling delay could busy-loop on a failing, contended or empty store.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("relay scan delays and error backoff must be positive")]
pub struct RelayConfigError;

/// Admission and backpressure configuration for one relay worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayConfig {
    claim_limit: NonZeroUsize,
    max_in_flight: NonZeroUsize,
    wait: RelayWaitPolicy,
}

impl RelayConfig {
    /// Set per-request and in-flight bounds and validate every scheduling delay.
    pub fn new(
        claim_limit: NonZeroUsize,
        max_in_flight: NonZeroUsize,
        wait: RelayWaitPolicy,
    ) -> Result<Self, RelayConfigError> {
        if wait.delays().contains(&Duration::ZERO) {
            return Err(RelayConfigError);
        }
        Ok(Self {
            claim_limit,
            max_in_flight,
            wait,
        })
    }

    /// Maximum number of durable claims per request.
    #[must_use]
    pub const fn claim_limit(self) -> NonZeroUsize {
        self.claim_limit
    }

    /// Maximum number of claims being prepared, published or settled.
    #[must_use]
    pub const fn max_in_flight(self) -> NonZeroUsize {
        self.max_in_flight
    }

    /// Scheduling delays and empty-page bound selected by the host.
    #[must_use]
    pub const fn wait_policy(self) -> RelayWaitPolicy {
        self.wait
    }
}

/// Counts the closed outcomes produced by one bounded relay batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayReport {
    claimed: usize,
    published: usize,
    retried: usize,
    dead_lettered: usize,
    fenced: usize,
    scan_progress: OutboxScanProgress,
}

impl RelayReport {
    /// Whether to continue a bounded slice, retry after a short delay, or enter the idle wait.
    #[must_use]
    pub const fn scan_progress(self) -> OutboxScanProgress {
        self.scan_progress
    }
    /// Number of durable claims admitted into this batch.
    #[must_use]
    pub const fn claimed(self) -> usize {
        self.claimed
    }
    /// Number of claims settled as durably published.
    #[must_use]
    pub const fn published(self) -> usize {
        self.published
    }
    /// Number of claims returned for same-identity retry.
    #[must_use]
    pub const fn retried(self) -> usize {
        self.retried
    }
    /// Number of permanently rejected publishes moved to dead letter.
    #[must_use]
    pub const fn dead_lettered(self) -> usize {
        self.dead_lettered
    }
    /// Number of claims fenced before publication.
    #[must_use]
    pub const fn fenced(self) -> usize {
        self.fenced
    }
}

/// Relay one bounded batch and drain every claimed entry before returning.
///
/// Claims are processed concurrently up to `limit`. If several entries fail, all already claimed
/// entries are still driven to completion and every failure is retained in original claim order.
pub async fn relay_once<P, S, U, C, E>(
    binding: rss_transactional_messaging::fence::ExecutionBinding,
    store: &S,
    publisher: &U,
    clock: &C,
    emitter: &E,
    limit: NonZeroUsize,
) -> Result<RelayReport, RelayFailures<S::Recovery>>
where
    P: Sync,
    S: OutboxRelayStore<P>,
    S::Claim: Sync,
    U: Publisher<P, Receipt = S::PublishReceipt>,
    C: ExecutionTimer,
    E: TransactionalMessagingEmitter,
{
    let budget = store.delivery_budget();
    let claims = claim_heads(binding, store, clock, budget, emitter, limit).await?;
    let scan_progress = claims.scan_progress();

    let mut results = stream::iter(claims.into_iter().enumerate().map(
        |(index, claim)| async move {
            (
                index,
                relay_claim(binding, store, publisher, clock, budget, emitter, claim).await,
            )
        },
    ))
    .buffer_unordered(limit.get())
    .collect::<Vec<_>>()
    .await;
    results.sort_unstable_by_key(|(index, _)| *index);

    let mut report = RelayReport {
        claimed: results.len(),
        scan_progress,
        ..RelayReport::default()
    };
    let mut failures = Vec::new();
    for (_, result) in results {
        match result {
            Ok(None) => report.fenced += 1,
            Ok(Some(OutboxDisposition::Published)) => report.published += 1,
            Ok(Some(OutboxDisposition::Retry)) => report.retried += 1,
            Ok(Some(OutboxDisposition::DeadLetter)) => report.dead_lettered += 1,
            Err(error) => failures.push(error),
        }
    }
    if failures.is_empty() {
        Ok(report)
    } else {
        Err(RelayFailures::new(failures))
    }
}

async fn claim_heads<P, S: OutboxRelayStore<P>>(
    binding: ExecutionBinding,
    store: &S,
    clock: &impl ExecutionTimer,
    budget: DeliveryBudget,
    emitter: &impl TransactionalMessagingEmitter,
    limit: NonZeroUsize,
) -> Result<OutboxClaimBatch<S::Claim>, RelayFailure<S::Recovery>> {
    let claim_started = clock.now();
    let claim_deadline = absolute_deadline(clock, budget.settle_timeout(), emitter)?;
    let claims = observed_within(clock, claim_deadline, &[], |deadline| {
        store.claim_partition_heads(binding, limit, deadline)
    })
    .await
    .and_then(|attempt| attempt.into_result().map_err(RelayFailureKind::Transaction))
    .map_err(|outcome| RelayFailure::new(RelayOperation::Claim, outcome, None))
    .and_then(|claims| {
        if let Err(error) = claims.validate_limit(limit) {
            tracing::warn!(
                actual = error.actual(),
                limit = error.limit(),
                "outbox provider exceeded the requested claim limit"
            );
            let messages = claims
                .into_iter()
                .take(limit.get())
                .map(|claim| OutboxMessage::new(binding, S::message(&claim)))
                .collect();
            return Err(RelayFailure::new(
                RelayOperation::Claim,
                RelayFailureKind::RejectedCommitted(OutboxFailure::new(
                    MessagingError::new(MessagingErrorKind::Invariant, error),
                    messages,
                )),
                None,
            ));
        }
        Ok(claims)
    })
    .inspect_err(|error| {
        emit_runtime_failure(
            emitter,
            TransactionalMessagingRuntimePhase::RelayClaim,
            error.kind(),
        )
    })?;
    emitter.emit(TransactionalMessagingObservation::RelayTick {
        phase: TransactionalMessagingRelayPhase::Claim,
        duration: clock.now().saturating_duration_since(claim_started),
    });

    Ok(claims)
}

type ClaimOutcome<R> = Result<Option<OutboxDisposition>, RelayFailure<R>>;

async fn relay_claim<P, S, U, C, E>(
    binding: ExecutionBinding,
    store: &S,
    publisher: &U,
    clock: &C,
    budget: DeliveryBudget,
    emitter: &E,
    claim: S::Claim,
) -> ClaimOutcome<S::Recovery>
where
    P: Sync,
    S: OutboxRelayStore<P>,
    S::Claim: Sync,
    U: Publisher<P, Receipt = S::PublishReceipt>,
    C: ExecutionTimer,
    E: TransactionalMessagingEmitter,
{
    let original = OutboxMessage::new(binding, S::message(&claim));
    let preparation = |error| {
        RelayFailure::new(
            RelayOperation::Lease,
            RelayFailureKind::Preparation(OutboxFailure::new(error, vec![original.clone()])),
            None,
        )
    };
    let extend_deadline =
        absolute_deadline(clock, budget.settle_timeout(), emitter).map_err(preparation)?;
    let extend_started = clock.now();
    let extended = observed_within(
        clock,
        extend_deadline,
        std::slice::from_ref(&original),
        |deadline| store.extend(&claim, deadline),
    )
    .await
    .map_err(|outcome| RelayFailure::new(RelayOperation::Lease, outcome, None))
    .and_then(|result| result.map_err(preparation));
    let (remaining, delivery_remaining) = match extended {
        Err(error) => {
            emit_runtime_failure(
                emitter,
                TransactionalMessagingRuntimePhase::RelayLease,
                error.kind(),
            );
            return Err(error);
        }
        Ok(OutboxLeaseStatus::Held {
            remaining,
            delivery_remaining,
        }) => (remaining, delivery_remaining),
        Ok(OutboxLeaseStatus::Lost) => {
            emitter.emit(TransactionalMessagingObservation::RelayLeaseLost);
            return Ok(None);
        }
    };
    let elapsed = clock.now().saturating_duration_since(extend_started);
    let remaining = remaining.saturating_sub(elapsed);
    let expired = delivery_remaining.is_some_and(|value| value.is_zero());
    let delivery_budget = delivery_remaining.map_or(remaining, |value| {
        value.saturating_sub(elapsed).min(remaining)
    });
    let publish_started = clock.now();
    let attempt_deadline =
        Deadline::from_timeout(clock, remaining.saturating_sub(budget.safety_margin())).map_err(
            |error| {
                let error = MessagingError::new(MessagingErrorKind::Invariant, error);
                emit_runtime_failure(
                    emitter,
                    TransactionalMessagingRuntimePhase::RelayDeadline,
                    error.kind(),
                );
                preparation(error)
            },
        )?;
    let settlement = if expired {
        OutboxSettlement::DeadLetter
    } else if budget.can_start_attempt(delivery_budget) {
        let publish_deadline = attempt_deadline.capped(clock, budget.publish_timeout());
        let outcome = match within(clock, publish_deadline, |deadline| {
            publisher.publish(S::message(&claim).envelope(), deadline)
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => deadline_elapsed_publish_outcome(),
        };
        if let Some(failure) = outcome.failure() {
            emitter.emit(TransactionalMessagingObservation::OutboxPublishFailure {
                stage: failure.stage(),
                reason: failure.reason(),
                ambiguous: outcome.is_ambiguous(),
            });
        }
        outcome.into_settlement()
    } else {
        OutboxSettlement::Retry
    };
    let disposition = settlement.disposition();
    let recovery = store.settlement_recovery(&claim, disposition);
    let settlement_deadline = attempt_deadline.capped(clock, budget.settle_timeout());
    if let Err(outcome) = observed_within(
        clock,
        settlement_deadline,
        std::slice::from_ref(&original),
        |deadline| store.settle(claim, settlement, deadline),
    )
    .await
    .and_then(|attempt| attempt.into_result().map_err(RelayFailureKind::Transaction))
    {
        let error = RelayFailure::new(
            RelayOperation::Settlement(disposition),
            outcome,
            Some(recovery),
        );
        emit_runtime_failure(
            emitter,
            TransactionalMessagingRuntimePhase::RelaySettlement,
            error.kind(),
        );
        return Err(error);
    }
    emitter.emit(TransactionalMessagingObservation::RelayTick {
        phase: TransactionalMessagingRelayPhase::Publish,
        duration: clock.now().saturating_duration_since(publish_started),
    });
    emitter.emit(TransactionalMessagingObservation::OutboxPublish {
        status: match disposition {
            OutboxDisposition::Published => TransactionalMessagingDisposition::Ack,
            OutboxDisposition::Retry => TransactionalMessagingDisposition::Requeue,
            OutboxDisposition::DeadLetter => TransactionalMessagingDisposition::Reject,
        },
    });
    Ok(Some(disposition))
}

async fn observed_within<T: Send, F: Future<Output = T> + Send>(
    clock: &impl ExecutionTimer,
    deadline: Deadline,
    messages: &[OutboxMessage],
    start: impl FnOnce(rss_transactional_messaging::policy::OperationDeadline) -> F + Send,
) -> Result<T, RelayFailureKind> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let invoked = AtomicBool::new(false);
    let started = &invoked;
    within(clock, deadline, |budget| async move {
        // Invoke the provider only after this wrapper is first polled, including implementations
        // that perform synchronous work while constructing their returned future.
        started.store(true, Ordering::Relaxed);
        start(budget).await
    })
    .await
    .map_err(|error| {
        let failure = OutboxFailure::new(error, messages.to_vec());
        if invoked.load(Ordering::Relaxed) {
            RelayFailureKind::Unobserved(failure)
        } else {
            RelayFailureKind::Preparation(failure)
        }
    })
}

fn deadline_elapsed_publish_outcome<R>() -> PublishOutcome<R> {
    PublishOutcome::Ambiguous(PublishFailure::new(
        PublishFailureKind::Transient,
        PublishFailureStage::Confirm,
        PublishFailureReason::DeadlineElapsed,
    ))
}

fn absolute_deadline(
    clock: &impl ExecutionTimer,
    timeout: Duration,
    emitter: &impl TransactionalMessagingEmitter,
) -> Result<Deadline, MessagingError> {
    Deadline::from_timeout(clock, timeout).map_err(|error| {
        let error = MessagingError::new(MessagingErrorKind::Invariant, error);
        emit_runtime_failure(
            emitter,
            TransactionalMessagingRuntimePhase::RelayDeadline,
            error.kind(),
        );
        error
    })
}

fn emit_runtime_failure(
    emitter: &impl TransactionalMessagingEmitter,
    phase: TransactionalMessagingRuntimePhase,
    kind: MessagingErrorKind,
) {
    emitter.emit(TransactionalMessagingObservation::RuntimeFailure { phase, kind });
}

/// Dependencies owned by one caller-driven outbox relay worker.
pub struct RelayWorker<P, S, U, C, E> {
    store: Arc<S>,
    publisher: Arc<U>,
    clock: Arc<C>,
    emitter: Arc<E>,
    config: RelayConfig,
    payload: PhantomData<fn() -> P>,
}

impl<P, S, U, C, E> RelayWorker<P, S, U, C, E>
where
    P: Send + Sync,
    S: OutboxRelayStore<P>,
    S::Claim: Sync,
    U: Publisher<P, Receipt = S::PublishReceipt>,
    C: ExecutionTimer,
    E: TransactionalMessagingEmitter,
{
    /// Bind all mandatory relay dependencies without defaults.
    #[must_use]
    pub const fn new(
        store: Arc<S>,
        publisher: Arc<U>,
        clock: Arc<C>,
        emitter: Arc<E>,
        config: RelayConfig,
    ) -> Self {
        Self {
            store,
            publisher,
            clock,
            emitter,
            config,
            payload: PhantomData,
        }
    }

    /// Drive this worker on the caller's Tokio host until cancellation or failure.
    ///
    /// Cancellation or a fatal error stops new requests. An outstanding claim request runs
    /// to its original deadline. All handles received are driven through preparation and settlement.
    /// If a claim committed but its reply was lost, the store recovers it under its lease and
    /// fencing rules. Keep polling this future after cancelling the token.
    /// The host owns the final drain timeout: dropping this future (or aborting and
    /// joining its task) forcibly ends work without inventing a durable outcome.
    /// This method does not spawn a task or catch provider panics.
    pub async fn run(
        self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        token: tokio_util::sync::CancellationToken,
    ) -> Result<(), RelayFailures<S::Recovery>> {
        if token.is_cancelled() {
            return Ok(());
        }
        let longest_delay = self
            .config
            .wait
            .delays()
            .into_iter()
            .max()
            .unwrap_or_default();
        absolute_deadline(self.clock.as_ref(), longest_delay, self.emitter.as_ref())?;
        self.drive(binding, &token).await
    }

    async fn drive(
        &self,
        binding: ExecutionBinding,
        token: &tokio_util::sync::CancellationToken,
    ) -> Result<(), RelayFailures<S::Recovery>> {
        let clock = self.clock.as_ref();
        let emitter = self.emitter.as_ref();
        let store = self.store.as_ref();
        let budget = store.delivery_budget();
        let mut active = FuturesUnordered::new();
        let mut admission = Admission::Ready(0);

        while !token.is_cancelled() && !matches!(admission, Admission::Stopped(_)) {
            if let Some(limit) = admission.capacity(self.config, active.len()) {
                // Start ready work before a synchronous store can fill the whole window.
                if let Some(Some(result)) = active.next().now_or_never() {
                    admission.completed(result, &self.config, clock, emitter);
                    continue;
                }
                if token.is_cancelled() {
                    break;
                }
                let request = claim_heads(binding, store, clock, budget, emitter, limit);
                let batch = admission
                    .scan(request, &mut active, &self.config, clock, emitter, token)
                    .await;
                for claim in batch.into_iter().flatten() {
                    active.push(relay_claim(
                        binding,
                        store,
                        self.publisher.as_ref(),
                        clock,
                        budget,
                        emitter,
                        claim,
                    ));
                }
                // Ready in-memory providers must also share the caller's executor.
                tokio::task::yield_now().await;
                continue;
            }
            tokio::select! {
                biased;
                () = token.cancelled() => break,
                Some(result) = active.next(), if !active.is_empty() => {
                    admission.completed(result, &self.config, clock, emitter);
                }
                () = admission.wait(clock) => admission = Admission::Ready(0),
            }
        }
        admission
            .drain(&mut active, &self.config, clock, emitter)
            .await
    }
}

enum Admission<R> {
    Ready(usize),
    Idle(Deadline),
    Backoff(Deadline),
    Stopped(Vec<RelayFailure<R>>),
}

impl<R> Admission<R> {
    fn capacity(&self, config: RelayConfig, in_flight: usize) -> Option<NonZeroUsize> {
        match self {
            Self::Ready(_) => NonZeroUsize::new(
                (config.max_in_flight.get() - in_flight).min(config.claim_limit.get()),
            ),
            _ => None,
        }
    }

    // A claim can already be durable while its reply is pending. Finish the one
    // request even if cancellation or a fatal settlement stops future admission.
    async fn scan<T, F: Future<Output = ClaimOutcome<R>>>(
        &mut self,
        request: impl Future<Output = Result<OutboxClaimBatch<T>, RelayFailure<R>>>,
        active: &mut FuturesUnordered<F>,
        config: &RelayConfig,
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
        token: &tokio_util::sync::CancellationToken,
    ) -> Option<OutboxClaimBatch<T>> {
        tokio::pin!(request);
        let before = active.len();
        let full_slice =
            matches!(*self, Self::Ready(n) if n == config.wait.empty_pages_per_slice.get() - 1);
        let claims = loop {
            tokio::select! {
                biased;
                () = token.cancelled(), if !matches!(self, Self::Stopped(_)) => self.stop(),
                result = &mut request => break result,
                Some(result) = active.next(), if !active.is_empty() => {
                    self.completed(result, config, clock, emitter);
                }
            }
        };
        match claims {
            Ok(batch) => {
                self.scanned(
                    batch.is_empty().then(|| batch.scan_progress()),
                    full_slice,
                    active.len() != before,
                    config.wait,
                    clock,
                    emitter,
                );
                Some(batch)
            }
            Err(error) => {
                self.failed(error, config, clock, emitter);
                None
            }
        }
    }

    fn scanned(
        &mut self,
        empty: Option<OutboxScanProgress>,
        full_slice: bool,
        completed: bool,
        policy: RelayWaitPolicy,
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
    ) {
        match (empty, &mut *self) {
            (_, Self::Stopped(_)) => {}
            (Some(OutboxScanProgress::Continue), _) if full_slice => {
                self.backoff(clock, emitter, policy.continuation_delay)
            }
            (Some(OutboxScanProgress::RetryLater), _) => {
                self.backoff(clock, emitter, policy.contention_delay)
            }
            (Some(OutboxScanProgress::Continue), Self::Ready(n)) => *n += 1,
            (Some(OutboxScanProgress::Complete), Self::Ready(_)) if !completed => {
                *self = Self::delay(clock, emitter, policy.idle_scan_interval, Self::Idle);
            }
            (_, Self::Ready(n)) => *n = 0,
            _ => {}
        }
    }

    async fn drain<F: Future<Output = ClaimOutcome<R>>>(
        mut self,
        active: &mut FuturesUnordered<F>,
        config: &RelayConfig,
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
    ) -> Result<(), RelayFailures<R>> {
        self.stop();
        while let Some(result) = active.next().await {
            self.completed(result, config, clock, emitter);
        }
        match self {
            Admission::Stopped(errors) if !errors.is_empty() => Err(RelayFailures::new(errors)),
            _ => Ok(()),
        }
    }

    fn stop(&mut self) {
        if !matches!(self, Self::Stopped(_)) {
            *self = Self::Stopped(Vec::new());
        }
    }

    fn delay(
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
        duration: Duration,
        state: fn(Deadline) -> Self,
    ) -> Self {
        absolute_deadline(clock, duration, emitter)
            .map_or_else(|error| Self::Stopped(vec![error.into()]), state)
    }

    // Independent scan and in-flight errors can arrive in either order.
    fn backoff(
        &mut self,
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
        duration: Duration,
    ) {
        let next = Self::delay(clock, emitter, duration, Self::Backoff);
        if matches!((&*self, &next), (Self::Backoff(old), Self::Backoff(new)) if old.instant() >= new.instant())
        {
            return;
        }
        *self = next;
    }

    async fn wait(&self, clock: &impl ExecutionTimer) {
        match self {
            Self::Idle(at) | Self::Backoff(at) => clock.sleep_until(*at).await,
            _ => std::future::pending().await,
        }
    }

    fn completed(
        &mut self,
        result: ClaimOutcome<R>,
        config: &RelayConfig,
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
    ) {
        match result {
            Err(error) => self.failed(error, config, clock, emitter),
            Ok(_) if matches!(self, Self::Idle(_)) => *self = Self::Ready(0),
            Ok(_) => {}
        }
    }

    fn failed(
        &mut self,
        error: RelayFailure<R>,
        config: &RelayConfig,
        clock: &impl ExecutionTimer,
        emitter: &impl TransactionalMessagingEmitter,
    ) {
        let recoverable = error.retryable();
        if let Self::Stopped(failures) = self {
            // The drain is bounded by max_in_flight. Never hide another uncertain result.
            failures.push(error);
        } else if recoverable {
            tracing::warn!(
                error_kind = error.kind().as_label(),
                "relay admission backing off"
            );
            self.backoff(clock, emitter, config.wait.error_backoff);
        } else {
            *self = Self::Stopped(vec![error]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_publish_outcome_is_the_closed_ambiguous_transient_tuple() {
        let outcome = deadline_elapsed_publish_outcome::<()>();
        assert!(outcome.is_ambiguous());
        let failure = outcome.failure().unwrap_or(PublishFailure::new(
            PublishFailureKind::Permanent,
            PublishFailureStage::Encode,
            PublishFailureReason::InvalidMessage,
        ));
        assert_eq!(failure.kind(), PublishFailureKind::Transient);
        assert_eq!(failure.stage(), PublishFailureStage::Confirm);
        assert_eq!(failure.reason(), PublishFailureReason::DeadlineElapsed);
    }
}
