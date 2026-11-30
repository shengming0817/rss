mod grant;
#[cfg(feature = "ledger")]
mod ledger;
mod validation;

use crate::{Error, Record, StagedAppend, WriteBudget};
use grant::Mode;
pub use grant::WriterGrant;
use rss_audit_core::PreparedAuditV1;
use rss_transactional_messaging_postgres::PgTransaction;
use sqlx::{PgConnection, Row};

/// A pool-free fact writer for the original tenant-bound fenced transaction.
#[derive(Clone)]
pub struct ScopedWriter {
    grant: WriterGrant,
    budget: WriteBudget,
}
impl ScopedWriter {
    /// Use the host's original shared preparation capacity.
    pub fn new(grant: WriterGrant, budget: WriteBudget) -> Self {
        Self { grant, budget }
    }

    /// Check the physical credential, schema, allowed facts and mode on the actual connection.
    pub async fn validate_in(&self, tx: &mut PgTransaction<'_>) -> Result<(), Error> {
        let tenant = tx.tenant_id();
        tx.with_connection_context(&mut &self.grant, move |grant, c| {
            Box::pin(async move { Ok(validation::validate(c, grant, tenant).await) })
        })
        .await?
    }

    /// Lock and authenticate the fixed Audit head before taking business locks.
    pub async fn lock_in(&self, tx: &mut PgTransaction<'_>) -> Result<(), Error> {
        let tenant = tx.tenant_id();
        tx.with_connection_context(&mut &self.grant, move |grant, c| {
            Box::pin(async move {
                Ok(match &grant.mode {
                    Mode::Plain => crate::probe::tenant(c, tenant).await,
                    #[cfg(feature = "ledger")]
                    Mode::Ledger(keys) => ledger::lock(c, grant, keys, tenant).await,
                })
            })
        })
        .await?
    }

    /// Stage a single permitted fact. An exact replay returns the original coordinates.
    pub async fn append_in(
        &self,
        tx: &mut PgTransaction<'_>,
        record: &PreparedAuditV1,
    ) -> Result<StagedAppend, Error> {
        self.run(tx, record, true)
            .await?
            .ok_or(Error::StorageContract)
    }

    /// Read the receipt only when grant, mode and the complete supplied record match.
    pub async fn receipt_in(
        &self,
        tx: &mut PgTransaction<'_>,
        record: &PreparedAuditV1,
    ) -> Result<Option<Record>, Error> {
        Ok(self.run(tx, record, false).await?.map(|r| r.record))
    }

    async fn run(
        &self,
        tx: &mut PgTransaction<'_>,
        record: &PreparedAuditV1,
        append: bool,
    ) -> Result<Option<StagedAppend>, Error> {
        let _capacity = self.budget.try_admit(std::slice::from_ref(record))?;
        let tenant = tx.tenant_id();
        tx.with_connection_context(&mut (&self.grant, record), move |(grant, record), c| {
            Box::pin(async move {
                if tenant != record.identity().tenant() {
                    return Ok(Err(Error::ScopeMismatch));
                }
                Ok(match &grant.mode {
                    Mode::Plain => plain(c, grant, record, append).await,
                    #[cfg(feature = "ledger")]
                    Mode::Ledger(keys) => ledger::run(c, grant, keys, record, append).await,
                })
            })
        })
        .await?
    }
}
fn staged(
    record: &PreparedAuditV1,
    pos: i64,
    seq: Option<u64>,
    inserted: bool,
) -> Result<StagedAppend, Error> {
    if pos < 0 {
        return Err(Error::StorageContract);
    }
    Ok(StagedAppend {
        record: Record {
            prepared: record.clone(),
            position: pos,
            ledger_sequence: seq,
        },
        inserted,
    })
}
async fn plain(
    c: &mut PgConnection,
    grant: &WriterGrant,
    record: &PreparedAuditV1,
    append: bool,
) -> Result<Option<StagedAppend>, Error> {
    let tenant = record.identity().tenant().to_string();
    let id = grant.id.to_string();
    if append {
        let row = sqlx::query(
            "SELECT * FROM rss_audit_writer.plain_append($1::text::uuid,$2::text::uuid,$3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(record.canonical_bytes())
        .fetch_one(c)
        .await?;
        Ok(Some(staged(
            record,
            row.try_get("pos")?,
            None,
            row.try_get("inserted")?,
        )?))
    } else {
        let pos: Option<i64> = sqlx::query_scalar(
            "SELECT rss_audit_writer.plain_receipt($1::text::uuid,$2::text::uuid,$3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(record.canonical_bytes())
        .fetch_one(c)
        .await?;
        pos.map(|pos| staged(record, pos, None, false)).transpose()
    }
}
