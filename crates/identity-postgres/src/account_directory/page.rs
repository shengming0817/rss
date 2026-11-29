//! Limit the candidate relation before loading any output-only snapshot.
use super::{
    AccountDirectoryRow, Cursor, after, column,
    department::{self, Plan},
    filter, uuid_operand,
};
use crate::transaction::{MutationError, corrupt};
use rss_identity_core::directory::{AccountQuery, Field};
use serde_json::Value;
use sqlx::{
    Arguments, PgConnection, Postgres, QueryBuilder, Row,
    postgres::{PgArguments, PgRow},
    types::Json,
};
use uuid::Uuid;

const SCALARS: &str = r#""principalId",login,enabled,"memberActive","hasLocalPassword","displayName",email,"profileStatus","departmentStatus""#;
const SNAPSHOT: &str = "(SELECT s.auth_facts #> '{department_snapshot,snapshot}' FROM identity_authority.sessions s WHERE s.tenant_id=$1::uuid AND s.session_id=";
const STATUS: &str = r#"coalesce(d.status,CASE WHEN b.enabled AND b."memberActive" THEN 'missing' ELSE 'unavailable' END) AS "departmentStatus",
    CASE WHEN d.status='available' THEN d.session_id END AS accepted_session"#;

fn ordering(sql: &mut QueryBuilder<Postgres>, query: &AccountQuery) {
    for (i, sort) in query.sort().iter().enumerate() {
        if i > 0 {
            sql.push(",");
        }
        sql.push(column(sort.field))
            .push(if sort.descending { " DESC" } else { " ASC" });
        if sort.field != Field::PrincipalId {
            sql.push(" NULLS LAST");
        }
    }
}

pub(super) struct Input<'a> {
    pub tenant: String,
    pub department: Option<Uuid>,
    pub profile: Option<&'a str>,
    pub max_age: u32,
    pub now: i64,
}

impl Input<'_> {
    pub(super) async fn fetch(
        self,
        c: &mut PgConnection,
        query: &AccountQuery,
        seek: Option<&Cursor>,
        until: i64,
    ) -> Result<(Vec<PgRow>, Option<i64>), MutationError> {
        let mut plan = Plan::select(self.department, query);
        let mut next = None;
        if let Some(source) = self.department
            && plan != Plan::Full
        {
            match department::boundary(c, &self.tenant, source, self.now, until).await? {
                department::Boundary::Exact(at) => next = Some(at),
                department::Boundary::Scan => plan = Plan::Full,
            }
        }
        let mut sql = self.page(plan, query, seek)?;
        let rows = sql.build().fetch_all(c).await?;
        if plan == Plan::Full {
            next = rows
                .first()
                .map(|r| r.try_get("next_change"))
                .transpose()?
                .flatten();
        }
        Ok((rows, next))
    }

    fn page(
        self,
        plan: Plan,
        query: &AccountQuery,
        seek: Option<&Cursor>,
    ) -> Result<QueryBuilder<Postgres>, MutationError> {
        let mut args = PgArguments::default();
        args.add(self.tenant).map_err(|_| corrupt())?;
        args.add(self.department).map_err(|_| corrupt())?;
        args.add(self.now).map_err(|_| corrupt())?;
        args.add(self.profile).map_err(|_| corrupt())?;
        args.add(i64::from(self.max_age)).map_err(|_| corrupt())?;
        // Push a principal-only seek into all three base relations before joining them.
        let range = if matches!(plan, Plan::Basic | Plan::Display)
            && self.profile.is_none()
            && let ([sort], Some(cursor)) = (query.sort(), seek)
            && sort.field == Field::PrincipalId
        {
            args.add(cursor_id(cursor)?).map_err(|_| corrupt())?;
            Some(if sort.descending {
                " WHERE principal_id < $6"
            } else {
                " WHERE principal_id > $6"
            })
        } else {
            None
        };
        let mut sql = QueryBuilder::with_arguments(
            concat!(
                "WITH profile_facts AS NOT MATERIALIZED (",
                include_str!("../profile-facts.sql"),
                ")"
            ),
            args,
        );
        sql.push(format_args!(
            include_str!("../account-directory.sql"),
            range = range.unwrap_or("")
        ));
        match plan {
            Plan::Available => available(&mut sql, query, seek)?,
            Plan::Display => {
                sql.push(r#", candidates AS MATERIALIZED (SELECT * FROM account_base WHERE "#);
                bounded(&mut sql, query, seek.filter(|_| range.is_none()))?;
                sql.push(", page AS (SELECT b.*,").push(STATUS)
                    .push(r#" FROM candidates b CROSS JOIN LATERAL (SELECT b."principalId" AS principal_id) owner LEFT JOIN LATERAL ("#)
                    .push(department::FACT).push(") d ON true)");
            }
            Plan::Full | Plan::Basic => {
                directory(&mut sql, plan);
                sql.push(", page AS (SELECT ")
                    .push(SCALARS)
                    .push(",accepted_session FROM directory r WHERE ");
                bounded(&mut sql, query, seek.filter(|_| range.is_none()))?;
            }
        }
        sql.push(" SELECT ").push(SCALARS);
        if query.fields().contains(&Field::DepartmentSnapshot) {
            sql.push(",CASE WHEN p.accepted_session IS NOT NULL AND row_number() OVER (ORDER BY ");
            ordering(&mut sql, query);
            sql.push(") <= ")
                .push_bind(i64::from(query.limit()))
                .push(" THEN ")
                .push(SNAPSHOT)
                .push("p.accepted_session) END");
        } else {
            sql.push(",NULL::jsonb");
        }
        sql.push(" AS snapshot");
        if plan == Plan::Full {
            // Retain the exact off-page transition even for an empty result.
            sql.push(",w.next_change FROM (SELECT min(next_change) AS next_change FROM department_facts) w LEFT JOIN page p ON true");
        } else {
            sql.push(" FROM page p");
        }
        sql.push(" ORDER BY ");
        ordering(&mut sql, query);
        Ok(sql)
    }
}

fn cursor_id(cursor: &Cursor) -> Result<Uuid, MutationError> {
    uuid_operand(
        cursor.position[0]
            .as_str()
            .ok_or(MutationError::InvalidInput)?,
    )
}

fn bounded(
    sql: &mut QueryBuilder<Postgres>,
    query: &AccountQuery,
    seek: Option<&Cursor>,
) -> Result<(), MutationError> {
    if let Some(expression) = query.filter() {
        filter(sql, expression)?;
    } else {
        sql.push("true");
    }
    if let Some(cursor) = seek {
        after(sql, query, &cursor.position)?;
    }
    sql.push(" ORDER BY ");
    ordering(sql, query);
    sql.push(" LIMIT ")
        .push_bind(i64::from(query.limit()) + 1)
        .push(")");
    Ok(())
}

fn directory(sql: &mut QueryBuilder<Postgres>, plan: Plan) {
    if plan == Plan::Full {
        sql.push(", department_facts AS MATERIALIZED (SELECT owner.principal_id,d.* FROM (")
            .push(department::OWNERS).push(") owner CROSS JOIN LATERAL (")
            .push(department::FACT).push(") d), directory AS (SELECT b.*,").push(STATUS)
            .push(",").push(SNAPSHOT).push(r#"d.session_id) AS "departmentSnapshot" FROM account_base b LEFT JOIN department_facts d ON d.principal_id=b."principalId")"#);
    } else {
        sql.push(r#", directory AS (SELECT b.*, 'unavailable'::text AS "departmentStatus",NULL::uuid AS accepted_session FROM account_base b)"#);
    }
}

fn available(
    sql: &mut QueryBuilder<Postgres>,
    query: &AccountQuery,
    seek: Option<&Cursor>,
) -> Result<(), MutationError> {
    let descending = query.sort()[0].descending;
    let direction = if descending { " DESC" } else { " ASC" };
    sql.push(", chosen AS MATERIALIZED (SELECT owner.principal_id,d.session_id AS accepted_session FROM (")
        .push(department::OWNERS);
    if let Some(cursor) = seek {
        sql.push(if descending {
            " AND e.principal_id < "
        } else {
            " AND e.principal_id > "
        })
        .push_bind(cursor_id(cursor)?);
    }
    // Keep the per-owner classification below the ordered LIMIT, including sparse matches.
    sql.push(" ORDER BY e.principal_id").push(direction).push(") owner CROSS JOIN LATERAL (")
        .push(department::FACT).push(" OFFSET 0) d WHERE d.status='available' ORDER BY owner.principal_id").push(direction)
        .push(" LIMIT ").push_bind(i64::from(query.limit()) + 1)
        .push(r#"), page AS (SELECT b.*,'available'::text AS "departmentStatus",chosen.accepted_session FROM chosen CROSS JOIN LATERAL (SELECT * FROM account_base WHERE "principalId"=chosen.principal_id OFFSET 0) b)"#);
    Ok(())
}
pub(super) fn decode(row: &PgRow, id: Uuid) -> Result<AccountDirectoryRow, MutationError> {
    Ok(AccountDirectoryRow {
        principal_id: id.to_string(),
        login: row.try_get("login")?,
        enabled: row.try_get("enabled")?,
        member_active: row.try_get("memberActive")?,
        has_local_password: row.try_get("hasLocalPassword")?,
        display_name: row.try_get("displayName")?,
        email: row.try_get("email")?,
        profile_status: row.try_get("profileStatus")?,
        department_status: row.try_get("departmentStatus")?,
        department_snapshot: row
            .try_get::<Option<Json<_>>, _>("snapshot")
            .map_err(|_| corrupt())?
            .map(|v| v.0),
    })
}

pub(super) fn position(query: &AccountQuery, row: &PgRow) -> Result<Vec<Value>, MutationError> {
    query
        .sort()
        .iter()
        .map(|sort| {
            let field = sort.field;
            Ok(if field == Field::PrincipalId {
                Value::from(row.try_get::<Uuid, _>(field.name())?.to_string())
            } else if field.boolean() {
                Value::from(row.try_get::<bool, _>(field.name())?)
            } else {
                Value::from(row.try_get::<Option<&str>, _>(field.name())?)
            })
        })
        .collect()
}
