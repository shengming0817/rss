use super::{WriterGrant, staged};
use crate::{Error, StagedAppend};
use hmac::{Hmac, Mac};
use rss_audit_core::PreparedAuditV1;
use rss_ledger::{AuthenticationTag, Authenticator, ChainAppender, LedgerId, Sequence};
use rss_request_context::TenantId;
use sha2::Sha256;
use sqlx::{PgConnection, Row, postgres::PgRow};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) struct Keys {
    pub signer: Arc<Authenticator>,
    pub write: Zeroizing<[u8; 32]>,
}
impl Keys {
    pub fn derive(id: Uuid, signer: Arc<Authenticator>, secret: &[u8]) -> Result<Self, Error> {
        if secret.len() < 32 {
            return Err(rss_audit_core::Error::from(rss_ledger::Error::InvalidKey).into());
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| Error::StorageContract)?;
        mac.update(b"rss.audit.write.key\0");
        mac.update(id.as_bytes());
        Ok(Self {
            signer,
            write: Zeroizing::new(mac.finalize().into_bytes().into()),
        })
    }
}

fn verified_tail<'a>(
    row: &PgRow,
    keys: &'a Keys,
    ledger: &'a LedgerId,
) -> Result<ChainAppender<'a>, Error> {
    let seq: Option<i64> = row.try_get("seq")?;
    let tag: Vec<u8> = row.try_get("tag")?;
    let digest: Option<Vec<u8>> = row.try_get("digest")?;
    let signed = match (seq, digest) {
        (None, None) if tag == [0; 32] => keys.signer.appender(ledger, None),
        (Some(seq), Some(digest)) => keys.signer.appender_from_digest(
            ledger,
            Sequence::new(u64::try_from(seq).map_err(|_| Error::StorageContract)?),
            AuthenticationTag::from_bytes(&tag).map_err(rss_audit_core::Error::from)?,
            digest
                .as_slice()
                .try_into()
                .map_err(|_| Error::StorageContract)?,
        ),
        _ => return Err(Error::StorageContract),
    };
    Ok(signed.map_err(rss_ledger_postgres::Error::from)?)
}
async fn head(c: &mut PgConnection, grant: &WriterGrant, tenant: TenantId) -> Result<PgRow, Error> {
    Ok(
        sqlx::query("SELECT * FROM rss_audit_writer.ledger_head($1::text::uuid,$2::text::uuid)")
            .bind(tenant.to_string())
            .bind(grant.id.to_string())
            .fetch_one(c)
            .await?,
    )
}
pub(super) async fn lock(
    c: &mut PgConnection,
    grant: &WriterGrant,
    keys: &Keys,
    tenant: TenantId,
) -> Result<(), Error> {
    verified_tail(
        &head(c, grant, tenant).await?,
        keys,
        &crate::runtime::ledger_id(tenant)?,
    )?;
    Ok(())
}
pub(super) async fn run(
    c: &mut PgConnection,
    grant: &WriterGrant,
    keys: &Keys,
    record: &PreparedAuditV1,
    append: bool,
) -> Result<Option<StagedAppend>, Error> {
    let request = record.append_request()?;
    let tenant = record.identity().tenant();
    let id = grant.id.to_string();
    let head = if append {
        Some(head(c, grant, tenant).await?)
    } else {
        None
    };
    let mut appender = head
        .as_ref()
        .map(|r| verified_tail(r, keys, request.ledger()))
        .transpose()?;
    // At READ COMMITTED this statement starts after the head-lock wait.
    let receipt = sqlx::query(
        "SELECT * FROM rss_audit_writer.ledger_receipt($1::text::uuid,$2::text::uuid,$3)",
    )
    .bind(tenant.to_string())
    .bind(&id)
    .bind(record.canonical_bytes())
    .fetch_optional(&mut *c)
    .await?;
    if let Some(row) = receipt {
        let verified = verified_tail(&row, keys, request.ledger())?;
        let seq = verified.sequence().ok_or(Error::StorageContract)?.get();
        return Ok(Some(staged(record, row.try_get("pos")?, Some(seq), false)?));
    }
    let (Some(appender), Some(head)) = (appender.as_mut(), head) else {
        return Ok(None);
    };
    let entry = appender
        .append(&request)
        .map_err(rss_ledger_postgres::Error::from)?;
    let xid: String = head.try_get("xid")?;
    let mut proof = Hmac::<Sha256>::new_from_slice(keys.write.as_slice())
        .map_err(|_| Error::StorageContract)?;
    proof.update(b"rss.audit.write\0");
    proof.update(grant.id.as_bytes());
    proof.update(&tenant.octets());
    proof.update(&entry.sequence().get().to_be_bytes());
    proof.update(xid.as_bytes());
    proof.update(&[0]);
    proof.update(&entry.body_digest());
    proof.update(entry.tag().as_bytes());

    let pos = sqlx::query_scalar(
        "SELECT rss_audit_writer.ledger_append($1::text::uuid,$2::text::uuid,$3,$4,$5,$6)",
    )
    .bind(tenant.to_string())
    .bind(id)
    .bind(record.canonical_bytes())
    .bind(entry.salt().as_slice())
    .bind(entry.tag().as_bytes().as_slice())
    .bind(proof.finalize().into_bytes().to_vec())
    .fetch_one(c)
    .await?;
    Ok(Some(staged(
        record,
        pos,
        Some(entry.sequence().get()),
        true,
    )?))
}
