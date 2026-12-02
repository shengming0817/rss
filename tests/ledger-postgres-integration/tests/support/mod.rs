use crate::pg_clock::TestClock;
use rss_ledger::{AppendRequest, Authenticator, ChainId, KeyId, LedgerId, RecordId};
use rss_ledger_postgres::{Committed, Control, Error};
use rss_request_context::{Deadline, TenantId};
use rss_transactional_messaging::transaction::LocalTxAttempt;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const SCHEMAS: &[(&str, &str)] = &[("rss_ledger", rss_ledger_postgres::MIGRATION_SQL)];
pub fn control(cancel: &CancellationToken) -> anyhow::Result<Control<'_, TestClock>> {
    Ok(Control::new(
        &TestClock,
        Deadline::from_timeout(&TestClock, Duration::from_secs(20))?,
        cancel,
    ))
}
pub fn auth() -> anyhow::Result<Authenticator> {
    Ok(Authenticator::new(KeyId::parse("test-key")?, vec![42; 32])?)
}
pub fn request(tenant: &str, id: &str, payload: &[u8]) -> anyhow::Result<AppendRequest> {
    Ok(AppendRequest::new(
        LedgerId::new(TenantId::parse(tenant)?, ChainId::parse("ledger")?),
        RecordId::parse(id)?,
        payload.to_vec(),
    )?)
}
pub fn committed<T>(attempt: LocalTxAttempt<Committed<T>, Error>) -> Result<T, Error> {
    attempt.fold(|v| Ok(v.into_value()), Err, Err, Err, Err, Err)
}
