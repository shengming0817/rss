use super::*;
use std::num::NonZeroUsize;
/// Settle the prepared domain's real outbox claims before the device store observes publication.
pub async fn publish(caller: &Caller, s: Scope, domain: &str, expected: usize) -> Result<()> {
    let outbox = PgOutboxStore::<()>::new(
        caller.runtime.clone(),
        MessagingDomain::parse(domain)?,
        DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )?,
    )?;
    let cutoff = deadline();
    let mut settled = 0;
    loop {
        let claims = outbox
            .claim_partition_heads(
                binding(s)?,
                NonZeroUsize::new(64).context("invalid batch")?,
                cutoff,
            )
            .await
            .into_result()?;
        if claims.is_empty() {
            break;
        }
        for claim in claims {
            outbox
                .settle(claim, OutboxSettlement::Published(()), cutoff)
                .await
                .into_result()?;
            settled += 1;
        }
        anyhow::ensure!(settled <= expected, "unexpected additional dispatch");
    }
    anyhow::ensure!(
        settled == expected,
        "expected {expected} publications, got {settled}"
    );
    Ok(())
}
