use crate::{
    pg::{self, TENANT},
    support::*,
};
use anyhow::Context;
use rss_audit_postgres::{Cursor, Error, Integrity, PgAudit, ReadLimit};
use rss_request_context::TenantId;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn continuation_keeps_the_original_upper_bound_and_rejects_an_oversized_page()
-> anyhow::Result<()> {
    pg::prove(&[AUDIT], async |db| {
        let cancel = CancellationToken::new();
        let c = control(&cancel)?;
        let store = PgAudit::new(db.writer.clone(), Integrity::Plain, budget()?, &c).await?;
        let start = Cursor::start(TenantId::parse(TENANT)?);
        let first = record(TENANT, "first", b"1")?;
        let second = record(TENANT, "second", b"2")?;
        let a = committed(store.append(&first, &c).await)?;
        let b = committed(store.append(&second, &c).await)?;
        let page = committed(store.read_page(start, ReadLimit::new(1, 4096)?, &c).await)?;
        assert_eq!(page.records().len(), 1);
        assert_eq!(page.records()[0].position(), a.record().position());
        let next = page.next().context("missing continuation")?;
        let total = u64::try_from(first.canonical_bytes().len() + second.canonical_bytes().len())?;
        assert_eq!(
            committed(store.read_page(start, ReadLimit::new(2, total)?, &c).await)?
                .records()
                .len(),
            2
        );
        assert!(matches!(
            committed(
                store
                    .read_page(start, ReadLimit::new(2, total - 1)?, &c)
                    .await
            ),
            Err(Error::ReadBudgetExceeded)
        ));
        let d = committed(store.append(&record(TENANT, "later", b"3")?, &c).await)?;
        let last = committed(store.read_page(next, ReadLimit::new(3, 4096)?, &c).await)?;
        assert_eq!(last.records().len(), 1);
        assert_eq!(last.records()[0].position(), b.record().position());
        assert!(last.next().is_none());
        let fresh = committed(store.read_page(start, ReadLimit::new(3, 4096)?, &c).await)?;
        assert_eq!(fresh.records().len(), 3);
        assert_eq!(fresh.records()[2].position(), d.record().position());
        Ok(())
    })
    .await
}
