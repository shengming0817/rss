//! Select the minimal department query for the requested fields.
use rss_identity_core::directory::{AccountQuery, Expression, Field};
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
