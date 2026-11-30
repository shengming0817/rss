//! Department page selection and the tenant-wide transition proof.
use crate::transaction::MutationError;
use rss_identity_core::directory::{AccountQuery, Expression, Field};
use sqlx::PgConnection;
use uuid::Uuid;

pub(super) const FACT: &str = include_str!("../department-facts.sql");
pub(super) const OWNERS: &str = "SELECT DISTINCT e.principal_id FROM identity_authority.external_identities e WHERE e.tenant_id=$1::uuid AND e.provider_id=$2";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Plan {
    Basic,
    Display,
    Available,
    Full,
}

impl Plan {
    pub(super) fn select(source: Option<Uuid>, query: &AccountQuery) -> Self {
        if source.is_none() {
            return Self::Basic;
        }
        if let Some(Expression::Compare {
            field: Field::DepartmentStatus,
            operator,
            values,
        }) = query.filter()
            && operator == "=="
            && values == &["available"]
            && matches!(query.sort(), [sort] if sort.field == Field::PrincipalId)
        {
            return Self::Available;
        }
        let mut fields = Vec::new();
        if let Some(filter) = query.filter() {
            filter.fields(&mut fields);
        }
        if fields
            .into_iter()
            .chain(query.sort().iter().map(|s| s.field))
            .any(Field::department)
        {
            Self::Full
        } else {
            Self::Display
        }
    }
}

pub(super) enum Boundary {
    Exact(i64),
    Scan,
}

pub(super) async fn boundary(
    c: &mut PgConnection,
    tenant: &str,
    source: Uuid,
    now: i64,
    until: i64,
) -> Result<Boundary, MutationError> {
    // Every real transition is one of these raw times. Only the earliest needs
    // verification. A stale winner requires the exact set query, including its page.
    const SQL: &str = concat!(
        "WITH earliest AS MATERIALIZED (
           SELECT * FROM (
             (SELECT department_observed_at AS at,principal_id,session_id FROM identity_authority.sessions
              WHERE tenant_id=$1::uuid AND source_provider_id=$2 AND department_observed_at>$3 AND department_observed_at<=$4
              ORDER BY department_observed_at LIMIT 1)
             UNION ALL
             (SELECT department_expires_at AS at,principal_id,session_id FROM identity_authority.sessions
              WHERE tenant_id=$1::uuid AND source_provider_id=$2 AND department_expires_at>$3 AND department_expires_at<=$4
              ORDER BY department_expires_at LIMIT 1)
           ) times ORDER BY at LIMIT 1
         ) SELECT owner.at, EXISTS(SELECT FROM LATERAL (",
        include_str!("../department-facts.sql"),
        ") d WHERE d.session_id=owner.session_id AND d.next_change=owner.at) FROM earliest owner"
    );
    let candidate: Option<(i64, bool)> = sqlx::query_as(SQL)
        .bind(tenant)
        .bind(source)
        .bind(now)
        .bind(until)
        .fetch_optional(c)
        .await?;
    Ok(match candidate {
        None => Boundary::Exact(until),
        Some((at, true)) => Boundary::Exact(at),
        Some((_, false)) => Boundary::Scan,
    })
}
