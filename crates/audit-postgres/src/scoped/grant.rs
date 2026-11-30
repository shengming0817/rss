use crate::Error;
use rss_audit_core::{Action, SourceIdentity};
use sqlx::PgConnection;
use uuid::Uuid;

/// One installation-owned binding of a physical login to a canonical Audit fact.
#[derive(Clone)]
pub struct WriterGrant {
    pub(super) id: Uuid,
    pub(super) source: SourceIdentity,
    pub(super) action: Action,
    pub(super) mode: Mode,
}
#[derive(Clone)]
pub(super) enum Mode {
    Plain,
    #[cfg(feature = "ledger")]
    Ledger(std::sync::Arc<super::ledger::Keys>),
}
impl WriterGrant {
    /// Stable installation grant ID, canonical source contract and allowed action.
    pub fn plain(id: Uuid, source: SourceIdentity, action: Action) -> Self {
        Self {
            id,
            source,
            action,
            mode: Mode::Plain,
        }
    }
    /// Select Ledger integrity and derive a per-grant SQL write key from a distinct host secret.
    #[cfg(feature = "ledger")]
    pub fn with_ledger(
        mut self,
        signer: std::sync::Arc<rss_ledger::Authenticator>,
        write_secret: &[u8],
    ) -> Result<Self, Error> {
        self.mode = Mode::Ledger(std::sync::Arc::new(super::ledger::Keys::derive(
            self.id,
            signer,
            write_secret,
        )?));
        Ok(self)
    }
    pub(super) fn keys(&self) -> (Option<&str>, Option<&[u8]>) {
        match &self.mode {
            Mode::Plain => (None, None),
            #[cfg(feature = "ledger")]
            Mode::Ledger(keys) => (
                Some(keys.signer.key_id().as_str()),
                Some(keys.write.as_slice()),
            ),
        }
    }
    /// Insert this grant through the separately provisioned installation connection.
    /// Fresh installations install each grant once. The caller owns schema grants and settlement.
    pub async fn install(&self, owner: &mut PgConnection, login: &str) -> Result<(), Error> {
        let contract = self.source.contract();
        let (key_id, key) = self.keys();
        sqlx::query("INSERT INTO rss_audit_writer.grants(scope_id,login,source_id,contract_id,major,schema_digest,action,key_id,write_key)
            VALUES($1::text::uuid,to_regrole(quote_ident($2)),$3,$4,$5,$6,$7,$8,$9)")
            .bind(self.id.to_string()).bind(login).bind(self.source.source_id().as_str())
            .bind(contract.id().as_str()).bind(i64::from(contract.version().major()))
            .bind(contract.schema_digest().as_str()).bind(self.action.as_str()).bind(key_id).bind(key)
            .execute(owner).await?;
        Ok(())
    }
}
