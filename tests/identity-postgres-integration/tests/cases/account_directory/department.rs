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
        ensure!(seen.len() < 5, "cursor failed to advance");
    }
    Ok(seen)
}

pub(super) async fn replay(
    f: &Fixture,
    source: &str,
    alice: &IssuedSession,
    bob: &IssuedSession,
    missing: [Uuid; 2],
    tree: &DepartmentSnapshot,
) -> Result<()> {
    let aid = alice.view().id.as_uuid();
    rejects_invalid_observation_time(f, aid).await?;
    let bid = bob.view().id.as_uuid();
    let subject = alice.identity().principal_id.as_uuid();
    let original: Vec<(Uuid, Value)> = sqlx::query_as(
        "SELECT session_id,auth_facts FROM identity_authority.sessions WHERE session_id=ANY($1)",
    )
    .bind(&[aid, bid][..])
    .fetch_all(&f.owner)
    .await?;
    let other = bob.identity().principal_id.as_uuid();
    duplicate_link(f, source, [subject, other], missing, tree).await?;
    let copy = losing_history(f, source, aid, tree).await?;
    eligibility(f, source, subject, tree).await?;
    ensure!(pages(f, source, true, "principalId", tree).await?.len() == 2);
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

#[allow(
    clippy::expect_used,
    reason = "invalid observation must fail in the real database"
)]
async fn rejects_invalid_observation_time(f: &Fixture, session: Uuid) -> Result<()> {
    for value in [
        serde_json::json!("invalid"),
        serde_json::json!(1.5),
        serde_json::json!(0),
        serde_json::Value::Null,
    ] {
        let mut tx = f.owner.begin().await?;
        fence(&mut tx, binding(f.key.tenant)).await?;
        sqlx::query("SET LOCAL ROLE identity_runtime")
            .execute(&mut *tx)
            .await?;
        let error = sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,observed_at}',$2::jsonb) WHERE session_id=$1")
            .bind(session).bind(value).execute(&mut *tx).await.expect_err("invalid observation time must not persist");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("23514")
        );
        tx.rollback().await?;
    }
    Ok(())
}

async fn duplicate_link(
    f: &Fixture,
    source: &str,
    present: [Uuid; 2],
    missing: [Uuid; 2],
    tree: &DepartmentSnapshot,
) -> Result<()> {
    // A second link for Alice must never produce a duplicate candidate.
    sqlx::query("INSERT INTO identity_authority.external_identities SELECT tenant_id,gen_random_uuid(),principal_id,provider_id,issuer,'oidc:alias' FROM identity_authority.external_identities WHERE principal_id=$1")
        .bind(present[0]).execute(&f.owner).await?;
    let mut expected = present.map(|id| id.to_string());
    expected.sort();
    let mut display: Vec<_> = missing
        .into_iter()
        .map(|id| (id.to_string(), "missing".to_owned()))
        .chain(
            expected
                .iter()
                .map(|id| (id.clone(), "available".to_owned())),
        )
        .collect();
    display.sort();
    for sort in ["principalId", "-principalId"] {
        assert_eq!(pages(f, source, false, sort, tree).await?, display);
        display.reverse();
        let rows = pages(f, source, true, sort, tree).await?;
        assert_eq!(rows.into_iter().map(|r| r.0).collect::<Vec<_>>(), expected);
        expected.reverse();
    }
    Ok(())
}

async fn losing_history(
    f: &Fixture,
    source: &str,
    aid: Uuid,
    tree: &DepartmentSnapshot,
) -> Result<Uuid> {
    // This copy has the same sequence and epochs, but loses the session UUID tie-break.
    let copy = Uuid::max();
    sqlx::query("INSERT INTO identity_authority.sessions
        (tenant_id,principal_id,session_id,authentication_source,credential_kind,token_hash,auth_epoch,membership_epoch,
         issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,auth_facts)
        SELECT tenant_id,principal_id,$2,authentication_source,credential_kind,sha256(uuid_send($2)),auth_epoch,membership_epoch,
         issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,
         jsonb_set(auth_facts,'{department_snapshot,snapshot,sourceRevision}',to_jsonb('superseded'::text))
         FROM identity_authority.sessions WHERE session_id=$1")
        .bind(aid).bind(copy).execute(&f.owner).await?;
    // A credential can be revoked while its accepted department fact remains current.
    sqlx::query("UPDATE identity_authority.sessions SET revoked_at=issued_at WHERE session_id=$1")
        .bind(aid)
        .execute(&f.owner)
        .await?;
    assert_eq!(pages(f, source, true, "principalId", tree).await?.len(), 2);
    let rows = pages(f, source, false, "-enabled,login", tree).await?;
    assert_eq!(rows.iter().filter(|(_, s)| s == "missing").count(), 2);
    Ok(copy)
}

async fn eligibility(
    f: &Fixture,
    source: &str,
    subject: Uuid,
    tree: &DepartmentSnapshot,
) -> Result<()> {
    for change in ["active=false", "active=true,epoch=epoch+1"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE identity_authority.memberships SET {change} WHERE principal_id=$1"
        )))
        .bind(subject)
        .execute(&f.owner)
        .await?;
        let rows = pages(f, source, false, "principalId", tree).await?;
        ensure!(rows.contains(&(subject.to_string(), "unavailable".into())));
        assert_eq!(pages(f, source, true, "principalId", tree).await?.len(), 1);
    }
    sqlx::query("UPDATE identity_authority.memberships SET epoch=epoch-1 WHERE principal_id=$1")
        .bind(subject)
        .execute(&f.owner)
        .await?;
    sqlx::query("UPDATE identity_authority.providers SET revocation_epoch=revocation_epoch+1 WHERE provider_id=$1::uuid").bind(source).execute(&f.owner).await?;
    assert!(
        pages(f, source, true, "principalId", tree)
            .await?
            .is_empty()
    );
    sqlx::query("UPDATE identity_authority.providers SET revocation_epoch=revocation_epoch-1 WHERE provider_id=$1::uuid").bind(source).execute(&f.owner).await?;
    Ok(())
}

/// Three current observations share a principal. Both foreign records outrank the local
/// record by sequence if either the source or tenant constraint is lost.
pub(super) async fn scope_rows(
    f: &Fixture,
    source: &str,
    other: &str,
    alice: &IssuedSession,
    present: [Uuid; 2],
    tree: &DepartmentSnapshot,
) -> Result<()> {
    let subject = alice.identity().principal_id.as_uuid();
    sqlx::query(
        "INSERT INTO identity_authority.accounts(tenant_id,principal_id) VALUES($1::uuid,$2)",
    )
    .bind(SYSTEM)
    .bind(subject)
    .execute(&f.owner)
    .await?;
    sqlx::query(
        "INSERT INTO identity_authority.memberships(tenant_id,principal_id) VALUES($1::uuid,$2)",
    )
    .bind(SYSTEM)
    .bind(subject)
    .execute(&f.owner)
    .await?;
    sqlx::query("INSERT INTO identity_authority.providers SELECT $1::uuid,provider_id,config_version,revocation_epoch,enabled,settings,assurance_profile,credential_version
        FROM identity_authority.providers WHERE tenant_id=$2::uuid AND provider_id=$3::uuid")
        .bind(SYSTEM).bind(A).bind(source).execute(&f.owner).await?;
    for (tenant, provider, label) in [(A, other, "other-source"), (SYSTEM, source, "other-tenant")]
    {
        let ext = Uuid::new_v4();
        sqlx::query("INSERT INTO identity_authority.external_identities VALUES($1::uuid,$2,$3,$4::uuid,'https://idp.example.test','oidc:scoped')")
            .bind(tenant).bind(ext).bind(subject).bind(provider).execute(&f.owner).await?;
        sqlx::query("INSERT INTO identity_authority.sessions
          (tenant_id,principal_id,session_id,authentication_source,credential_kind,token_hash,auth_epoch,membership_epoch,issued_at,idle_timeout,absolute_timeout,
           idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,facts_sequence,auth_facts)
          SELECT $1::uuid,principal_id,gen_random_uuid(),authentication_source,credential_kind,sha256(uuid_send($2)),auth_epoch,membership_epoch,issued_at,idle_timeout,absolute_timeout,
           idle_expires_at,absolute_expires_at,$2,$3::uuid,provider_epoch,facts_sequence+1,
           jsonb_set(auth_facts,'{department_snapshot,snapshot,sourceRevision}',to_jsonb($4::text))
          FROM identity_authority.sessions WHERE tenant_id=$5::uuid AND session_id=$6")
            .bind(tenant).bind(ext).bind(provider).bind(label).bind(A).bind(alice.view().id.as_uuid()).execute(&f.owner).await?;
    }
    let system = f
        .store
        .login_local(
            binding(f.system_key.tenant),
            login("platform"),
            password(),
            super::source(),
            None,
            deadline(),
        )
        .await?;
    for (provider, system_actor, label, expected) in [
        (source, false, tree.source_revision(), present.as_slice()),
        (other, false, "other-source", std::slice::from_ref(&subject)),
        (source, true, "other-tenant", std::slice::from_ref(&subject)),
    ] {
        check_scope(
            f,
            provider,
            system_actor.then_some(&system),
            subject,
            label,
            expected,
        )
        .await?;
    }
    Ok(())
}

async fn check_scope(
    f: &Fixture,
    source: &str,
    system: Option<&IssuedSession>,
    subject: Uuid,
    revision: &str,
    present: &[Uuid],
) -> Result<()> {
    let by_id = format!("principalId=={subject}");
    for (filter, expected) in [
        (by_id.as_str(), std::slice::from_ref(&subject)),
        ("departmentStatus==available", present),
    ] {
        let actor = if let Some(system) = system {
            f.store
                .inspect_session(
                    binding(f.system_key.tenant),
                    oidc::secret(system),
                    deadline(),
                )
                .await?
        } else {
            f.actor().await?
        };
        let q = AccountQuery::parse(
            Some(filter),
            None,
            Some("departmentStatus,departmentSnapshot"),
            Some(source),
            8,
        )?;
        let page = f.store.list_accounts(actor, q, None, deadline()).await?;
        assert!(page.next_cursor.is_none());
        assert_eq!(page.accounts.len(), expected.len());
        for (row, id) in page.accounts.iter().zip(expected) {
            assert_eq!(row.principal_id, id.to_string());
            assert_eq!(row.department_status, "available");
            assert_eq!(
                row.department_snapshot
                    .as_ref()
                    .map(DepartmentSnapshot::source_revision),
                Some(revision)
            );
        }
    }
    Ok(())
}
