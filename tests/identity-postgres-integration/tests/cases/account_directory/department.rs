//! Compare each signed fast-path page with a semantically equivalent set query.
use super::*;
use serde_json::Value;

fn payload(cursor: &str) -> Result<Value> {
    Ok(serde_json::from_slice(
        &URL_SAFE_NO_PAD.decode(cursor)?[32..],
    )?)
}

async fn pages(
    f: &Fixture,
    source: &str,
    available: bool,
    sort: &str,
    expires: i64,
    tree: &DepartmentSnapshot,
) -> Result<Vec<(String, String)>> {
    let filters = if available {
        (
            Some("departmentStatus==available"),
            "departmentStatus=in=(available)",
        )
    } else {
        (None, "departmentStatus=isnotnull=true")
    };
    let query = |filter| {
        AccountQuery::parse(
            filter,
            Some(sort),
            Some("departmentStatus,departmentSnapshot"),
            Some(source),
            1,
        )
    };
    let (fast, set) = (query(filters.0)?, query(Some(filters.1))?);
    let (mut left, mut right) = (None, None);
    let mut seen = Vec::new();
    loop {
        let a = read(f, &fast, left.as_deref()).await?;
        let b = read(f, &set, right.as_deref()).await?;
        assert_eq!(a.fields, fast.fields());
        assert_eq!(a.accounts.len(), b.accounts.len());
        for (x, y) in a.accounts.iter().zip(b.accounts) {
            assert_eq!(
                (&x.principal_id, &x.department_status, &x.login),
                (&y.principal_id, &y.department_status, &y.login)
            );
            assert_eq!(x.has_local_password, y.has_local_password);
            assert_eq!(x.department_snapshot, y.department_snapshot);
            assert_eq!(
                x.department_snapshot.as_ref(),
                (x.department_status == "available").then_some(tree)
            );
            seen.push((x.principal_id.clone(), x.department_status.clone()));
        }
        (left, right) = (a.next_cursor, b.next_cursor);
        assert_eq!(left.is_some(), right.is_some());
        let (Some(l), Some(r)) = (&left, &right) else {
            break;
        };
        let (l, r) = (payload(l)?, payload(r)?);
        assert_eq!(l["position"], r["position"]);
        assert_eq!(l["expires"], expires);
        assert_eq!(r["expires"], expires);
        ensure!(seen.len() < 5, "cursor failed to advance");
    }
    Ok(seen)
}

pub(super) async fn replay(
    f: &Fixture,
    source: &str,
    alice: &IssuedSession,
    bob: &IssuedSession,
    tree: &DepartmentSnapshot,
) -> Result<()> {
    let aid = alice.view().id.as_uuid();
    let bid = bob.view().id.as_uuid();
    let subject = alice.identity().principal_id.as_uuid();
    let original: Vec<(Uuid, Value)> = sqlx::query_as(
        "SELECT session_id,auth_facts FROM identity_authority.sessions WHERE session_id=ANY($1)",
    )
    .bind(&[aid, bid][..])
    .fetch_all(&f.owner)
    .await?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&f.owner)
            .await?;
    let end = now + 25;
    sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb($2::bigint)) WHERE session_id=ANY($1)")
        .bind(&[aid,bid][..]).bind(end).execute(&f.owner).await?;
    let other = bob.identity().principal_id.as_uuid();
    duplicate_link(f, source, subject, other, end, tree).await?;
    let copy = losing_history(f, source, aid, now + 17, end, tree).await?;
    eligibility(f, source, subject, end, tree).await?;
    let mut rollback = f.owner.begin().await?;
    sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb($2::bigint)) WHERE session_id=$1")
        .bind(bid).bind(now+9).execute(&mut *rollback).await?;
    rollback.rollback().await?;
    ensure!(
        pages(f, source, true, "principalId", end, tree)
            .await?
            .len()
            == 2
    );
    sqlx::query("DELETE FROM identity_authority.sessions WHERE session_id=$1")
        .bind(copy)
        .execute(&f.owner)
        .await?;
    for (id, facts) in original {
        sqlx::query("UPDATE identity_authority.sessions SET auth_facts=$2 WHERE session_id=$1")
            .bind(id)
            .bind(facts)
            .execute(&f.owner)
            .await?;
    }
    Ok(())
}

async fn duplicate_link(
    f: &Fixture,
    source: &str,
    subject: Uuid,
    other: Uuid,
    end: i64,
    tree: &DepartmentSnapshot,
) -> Result<()> {
    // A second link for Alice must never produce a duplicate candidate.
    sqlx::query("INSERT INTO identity_authority.external_identities SELECT tenant_id,gen_random_uuid(),principal_id,provider_id,issuer,'oidc:alias' FROM identity_authority.external_identities WHERE principal_id=$1")
        .bind(subject).execute(&f.owner).await?;
    let mut expected = [subject.to_string(), other.to_string()];
    expected.sort();
    for sort in ["principalId", "-principalId"] {
        let rows = pages(f, source, true, sort, end, tree).await?;
        assert_eq!(rows.into_iter().map(|r| r.0).collect::<Vec<_>>(), expected);
        expected.reverse();
    }
    Ok(())
}

async fn losing_history(
    f: &Fixture,
    source: &str,
    aid: Uuid,
    stale: i64,
    end: i64,
    tree: &DepartmentSnapshot,
) -> Result<Uuid> {
    // This copy has the same sequence and epochs, but loses the session UUID tie-break.
    let copy = Uuid::max();
    sqlx::query("INSERT INTO identity_authority.sessions
        (tenant_id,principal_id,session_id,authentication_source,credential_kind,token_hash,auth_epoch,membership_epoch,
         issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,auth_facts)
        SELECT tenant_id,principal_id,$2,authentication_source,credential_kind,sha256(uuid_send($2)),auth_epoch,membership_epoch,
         issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,
         jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb($3::bigint))
         FROM identity_authority.sessions WHERE session_id=$1")
        .bind(aid).bind(copy).bind(stale).execute(&f.owner).await?;
    // A credential can be revoked while its accepted department fact remains current.
    sqlx::query("UPDATE identity_authority.sessions SET revoked_at=issued_at, auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb(4102444800::bigint)) WHERE session_id=$1").bind(aid).execute(&f.owner).await?;
    assert_eq!(
        pages(f, source, true, "principalId", end, tree)
            .await?
            .len(),
        2
    );
    let rows = pages(f, source, false, "-enabled,login", end, tree).await?;
    assert_eq!(rows.iter().filter(|(_, s)| s == "missing").count(), 2);
    Ok(copy)
}

async fn eligibility(
    f: &Fixture,
    source: &str,
    subject: Uuid,
    end: i64,
    tree: &DepartmentSnapshot,
) -> Result<()> {
    for change in ["active=false", "active=true,epoch=epoch+1"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE identity_authority.memberships SET {change} WHERE principal_id=$1"
        )))
        .bind(subject)
        .execute(&f.owner)
        .await?;
        let rows = pages(f, source, false, "principalId", end, tree).await?;
        ensure!(rows.contains(&(subject.to_string(), "unavailable".into())));
        assert_eq!(
            pages(f, source, true, "principalId", end, tree)
                .await?
                .len(),
            1
        );
    }
    sqlx::query("UPDATE identity_authority.memberships SET epoch=epoch-1 WHERE principal_id=$1")
        .bind(subject)
        .execute(&f.owner)
        .await?;
    sqlx::query("UPDATE identity_authority.providers SET revocation_epoch=revocation_epoch+1 WHERE provider_id=$1::uuid").bind(source).execute(&f.owner).await?;
    assert!(
        pages(f, source, true, "principalId", end, tree)
            .await?
            .is_empty()
    );
    sqlx::query("UPDATE identity_authority.providers SET revocation_epoch=revocation_epoch-1 WHERE provider_id=$1::uuid").bind(source).execute(&f.owner).await?;
    Ok(())
}
