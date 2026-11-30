use super::{Mode, WriterGrant};
use crate::{AdmissionViolation, Error, SCOPED_LEDGER_SQL, SCOPED_SQL, probe::CatalogScope};
use rss_request_context::TenantId;
use sqlx::{PgConnection, Row};

pub(super) async fn validate(
    c: &mut PgConnection,
    grant: &WriterGrant,
    tenant: TenantId,
) -> Result<(), Error> {
    crate::validate_structure(c).await?;
    let mut scope = CatalogScope::open(c).await?;
    let checked = inspect(scope.connection(), grant, tenant).await;
    scope.restore().await?;
    checked
}
async fn inspect(c: &mut PgConnection, grant: &WriterGrant, tenant: TenantId) -> Result<(), Error> {
    let allowed: &[&str] = match &grant.mode {
        Mode::Plain => &["profile", "plain_append", "plain_receipt"],
        #[cfg(feature = "ledger")]
        Mode::Ledger(_) => &["profile", "ledger_head", "ledger_append", "ledger_receipt"],
    };
    let valid: bool = sqlx::query_scalar(include_str!("../scoped_admission.sql"))
        .bind(allowed)
        .bind(
            "(tenant_id = (NULLIF(current_setting('rss.tenant_id'::text, true), ''::text))::uuid)",
        )
        .fetch_one(&mut *c)
        .await?;
    if !valid {
        return Err(Error::Admission(AdmissionViolation::Permissions));
    }
    check_bodies(c).await?;
    let (key, _) = grant.keys();
    let row =
        sqlx::query("SELECT * FROM rss_audit_writer.profile($1::text::uuid,$2::text::uuid,$3)")
            .bind(tenant.to_string())
            .bind(grant.id.to_string())
            .bind(key.is_some())
            .fetch_one(&mut *c)
            .await?;
    let contract = grant.source.contract();
    if row.try_get::<&str, _>("source_id")? != grant.source.source_id().as_str()
        || row.try_get::<&str, _>("action")? != grant.action.as_str()
        || row.try_get::<&str, _>("contract_id")? != contract.id().as_str()
        || row.try_get::<i64, _>("major")? != i64::from(contract.version().major())
        || row.try_get::<&str, _>("schema_digest")? != contract.schema_digest().as_str()
        || row.try_get::<Option<&str>, _>("key_id")? != key
    {
        return Err(Error::Admission(AdmissionViolation::Permissions));
    }
    #[cfg(feature = "ledger")]
    if let Mode::Ledger(keys) = &grant.mode {
        use sha2::{Digest, Sha256};
        if row.try_get::<Option<&[u8]>, _>("write_key_hash")?
            != Some(Sha256::digest(keys.write.as_slice()).as_slice())
        {
            return Err(Error::Admission(AdmissionViolation::Permissions));
        }
        rss_ledger_postgres::validate_opaque_connection(c).await?;
        let crypto:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_extension e JOIN pg_namespace n ON e.extnamespace=n.oid
            JOIN pg_proc p ON p.pronamespace=n.oid JOIN pg_depend d ON d.objid=p.oid AND d.classid='pg_proc'::regclass
            AND d.refclassid='pg_extension'::regclass AND d.refobjid=e.oid AND d.deptype='e'
            WHERE e.extname='pgcrypto' AND n.nspname='rss_audit_crypto' AND p.proname='hmac'
            AND oidvectortypes(p.proargtypes)='bytea, bytea, text')").fetch_one(c).await?;
        if !crypto {
            return Err(Error::Admission(AdmissionViolation::Functions));
        }
    }
    Ok(())
}
async fn check_bodies(c: &mut PgConnection) -> Result<(), Error> {
    let rows=sqlx::query("SELECT p.proname::text AS name,p.prosrc,p.prosecdef,p.proisstrict,
            l.lanname::text AS lang,p.provolatile::text AS volatility,
            p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT p.proleakproof
            AND p.prokind='f' AND p.proparallel='u' AND p.pronargdefaults=0 AS settings
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
        WHERE n.nspname='rss_audit_writer'").fetch_all(c).await?;
    let enhanced = rows
        .iter()
        .any(|r| r.get::<&str, _>("name") == "ledger_head");
    let mut count = 0;
    for sql in [Some(SCOPED_SQL), enhanced.then_some(SCOPED_LEDGER_SQL)]
        .into_iter()
        .flatten()
    {
        for definition in sql.split("CREATE FUNCTION rss_audit_writer.").skip(1) {
            let name = definition.split_once('(').ok_or(Error::StorageContract)?.0;
            let (header, tail) = definition
                .split_once(" AS $fn$")
                .ok_or(Error::StorageContract)?;
            let body = tail.split_once("$fn$;").ok_or(Error::StorageContract)?.0;
            let matches = rows.iter().any(|r| {
                r.get::<&str, _>("name") == name
                    && r.get::<&str, _>("prosrc") == body
                    && r.get::<bool, _>("prosecdef") == header.contains("SECURITY DEFINER")
                    && r.get::<bool, _>("proisstrict") == header.contains(" STRICT")
                    && r.get::<&str, _>("lang")
                        == if header.contains("LANGUAGE plpgsql") {
                            "plpgsql"
                        } else {
                            "sql"
                        }
                    && r.get::<&str, _>("volatility")
                        == if header.contains("IMMUTABLE") {
                            "i"
                        } else if header.contains("STABLE") {
                            "s"
                        } else {
                            "v"
                        }
                    && r.get::<Option<bool>, _>("settings") == Some(true)
            });
            if !matches {
                return Err(Error::Admission(AdmissionViolation::Functions));
            }
            count += 1;
        }
    }
    if rows.len() != count {
        return Err(Error::Admission(AdmissionViolation::Functions));
    }
    Ok(())
}
