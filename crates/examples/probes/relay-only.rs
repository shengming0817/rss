//! A delivery-only provider implements no transaction or append API.
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    outbox::{
        OutboxClaimBatch, OutboxLeaseStatus, OutboxRelayStore, OutboxSettlement, PendingMessage,
    },
    policy::{DeliveryBudget, OperationDeadline},
};
use rss_transactional_messaging::{outbox::OutboxFailure, transaction::LocalTxAttempt};
use std::num::NonZeroUsize;
struct EmptyRelay(DeliveryBudget);
impl OutboxRelayStore<Vec<u8>> for EmptyRelay {
    type Claim = PendingMessage<Vec<u8>>;
    type Recovery = ();
    fn settlement_recovery(
        &self,
        _: &Self::Claim,
        _: rss_transactional_messaging::outbox::OutboxDisposition,
    ) {
        // reason: the probe has no records or durable recovery evidence.
    }
    type PublishReceipt = ();
    fn delivery_budget(&self) -> DeliveryBudget {
        self.0
    }
    async fn claim_partition_heads(
        &self,
        _: rss_transactional_messaging::fence::ExecutionBinding,
        limit: NonZeroUsize,
        _: OperationDeadline,
    ) -> LocalTxAttempt<OutboxClaimBatch<Self::Claim>, OutboxFailure> {
        // reason: this compile probe models a provider with no queued records.
        match OutboxClaimBatch::try_from_provider(
            Vec::new(),
            limit,
            rss_transactional_messaging::outbox::OutboxScanProgress::Complete,
        ) {
            Ok(batch) => LocalTxAttempt::committed(batch),
            Err(error) => LocalTxAttempt::not_started(OutboxFailure::new(
                MessagingError::new(MessagingErrorKind::Invariant, error),
                vec![],
            )),
        }
    }
    async fn extend(
        &self,
        _: &Self::Claim,
        _: OperationDeadline,
    ) -> Result<OutboxLeaseStatus, MessagingError> {
        Ok(OutboxLeaseStatus::Lost)
    }
    fn message(claim: &Self::Claim) -> &PendingMessage<Vec<u8>> {
        claim
    }
    async fn settle(
        &self,
        _: Self::Claim,
        _: OutboxSettlement<()>,
        _: OperationDeadline,
    ) -> LocalTxAttempt<(), OutboxFailure> {
        LocalTxAttempt::fenced(OutboxFailure::new(
            MessagingError::new(
                MessagingErrorKind::OwnershipLost,
                std::io::Error::other("no admitted claim"),
            ),
            vec![],
        ))
    }
}
fn requires_relay<T: OutboxRelayStore<Vec<u8>>>() {}
fn main() {
    requires_relay::<EmptyRelay>();
}
