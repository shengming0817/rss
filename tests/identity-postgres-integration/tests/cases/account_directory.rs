//! Replay signed continuations through the public directory and its normal RLS role.
mod department;
use crate::{federation_support as oidc, support::*};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rss_identity_core::{account::AccountKey, federation::ProviderView};
use rss_identity_core::{
    department::{DepartmentSnapshot, DepartmentSnapshotClaim, UpstreamDepartmentSnapshot},
    directory::AccountQuery,
};
use rss_identity_postgres::{
    AccountPage, AuthenticatedSession, AuthorityError, Federation, IssuedSession,
};
use uuid::Uuid;

async fn read(f: &Fixture, q: &AccountQuery, cursor: Option<&str>) -> Result<AccountPage> {
    Ok(f.store
        .list_accounts(
            f.actor().await?,
            q.clone(),
            cursor.map(str::to_owned),
            deadline(),
        )
        .await?)
}

async fn first(f: &Fixture, q: &AccountQuery) -> Result<String> {
    read(f, q, None)
        .await?
        .next_cursor
        .context("expected a continuation")
}

async fn rejects(
    f: &Fixture,
    actor: AuthenticatedSession,
    q: &AccountQuery,
    cursor: &str,
) -> Result<()> {
    ensure!(matches!(
        f.store
            .list_accounts(actor, q.clone(), Some(cursor.into()), deadline())
            .await,
        Err(AuthorityError::CursorInvalidated)
    ));
    Ok(())
}

pub async fn run(f: &Fixture) -> Result<()> {
    let reader = f
        .store
        .create_local_account(f.actor().await?, login("reader"), password(), deadline())
        .await?
        .key();
    let mut nodes = vec![
        serde_json::json!({"id":"root","parentId":null,"displayName":"Root"}),
        serde_json::json!({"id":"leaf","parentId":"root","displayName":"Leaf"}),
    ];
    nodes.extend(
        (2..512)
            .map(|i| serde_json::json!({"id":i.to_string(),"parentId":"root","displayName":"n"})),
    );
    let tree: DepartmentSnapshot = serde_json::from_value(serde_json::json!({
        "version":1,"sourceRevision":"revision","memberships":["leaf"],
        "nodes":nodes
    }))?;
    *f.oidc
        .department
        .lock()
        .map_err(|_| anyhow::anyhow!("department fixture"))? =
        UpstreamDepartmentSnapshot::Present(tree.clone());
    let federation = oidc::service(f);
    let mut settings = oidc::settings().input();
    settings.claims.department_snapshot = Some(DepartmentSnapshotClaim::new("org".into(), 300)?);
    let selected = oidc::enabled_settings(f, &federation, settings.try_into()?).await?;
    let other = oidc::enabled(f, &federation).await?;
    let source = selected.id.to_string();
    let alice = observe(f, &federation, &selected, "alice").await?;
    let bob = observe(f, &federation, &selected, "bob").await?;
    profile_projection(f).await?;
    projection(f, &source, &tree).await?;
    department_pages(
        f,
        reader.principal.as_uuid(),
        &source,
        &other.id.to_string(),
        [&alice, &bob],
        &tree,
    )
    .await?;
    off_page_window(f, &source, alice.view().id.as_uuid()).await?;
    replay_writes(f, reader, &federation, &selected, &other).await?;
    deadline_during_page(
        f,
        reader.principal.as_uuid(),
        &source,
        bob.view().id.as_uuid(),
    )
    .await
}

async fn department_pages(
    f: &Fixture,
    reader: Uuid,
    source: &str,
    other: &str,
    [alice, bob]: [&IssuedSession; 2],
    tree: &DepartmentSnapshot,
) -> Result<()> {
    let federated = [
        alice.identity().principal_id.as_uuid(),
        bob.identity().principal_id.as_uuid(),
    ];
    ordered_pages(f, reader, federated).await?;
    let mut missing = [f.key.principal.as_uuid(), reader];
    let mut present = federated;
    missing.sort();
    present.sort();
    let sorted = AccountQuery::parse(
        None,
        Some("-departmentStatus"),
        Some("departmentStatus"),
        Some(source),
        1,
    )?;
    assert_pages(
        f,
        &sorted,
        &[missing[0], missing[1], present[0], present[1]],
        &present,
    )
    .await?;
    department::replay(f, source, alice, bob, missing, tree).await?;
    department::scope_rows(f, source, other, alice, present, tree).await
}

async fn observe(
    f: &Fixture,
    federation: &Federation,
    provider: &ProviderView,
    subject: &str,
) -> Result<IssuedSession> {
    let state = oidc::begin(f, federation, provider).await?;
    Ok(oidc::issued(
        oidc::finish(federation, state, subject).await?,
    ))
}

struct SavedPage {
    query: AccountQuery,
    cursor: String,
    next_principal: String,
}

async fn capture_pages(f: &Fixture, source: &str) -> Result<Vec<SavedPage>> {
    let queries = [
        AccountQuery::parse(None, None, Some("principalId"), None, 1)?,
        AccountQuery::parse(
            Some("departmentSubtree==root"),
            None,
            Some("principalId"),
            Some(source),
            1,
        )?,
        AccountQuery::parse(
            None,
            Some("-departmentStatus"),
            Some("principalId"),
            Some(source),
            1,
        )?,
        AccountQuery::parse(None, None, Some("departmentSnapshot"), Some(source), 1)?,
    ];
    let mut pages = Vec::new();
    for q in queries {
        let cursor = first(f, &q).await?;
        let id = read(f, &q, Some(&cursor))
            .await?
            .accounts
            .remove(0)
            .principal_id;
        pages.push(SavedPage {
            query: q,
            cursor,
            next_principal: id,
        });
    }
    Ok(pages)
}

async fn replay_writes(
    f: &Fixture,
    reader: AccountKey,
    federation: &Federation,
    selected: &ProviderView,
    other: &ProviderView,
) -> Result<()> {
    let source = selected.id.to_string();
    let pages = capture_pages(f, &source).await?;
    federation
        .enable_provider(f.actor().await?, other.id, other.version, false, deadline())
        .await?;
    let mut rollback = f.owner.begin().await?;
    sqlx::query("UPDATE identity_authority.providers SET enabled=false WHERE tenant_id=$1::uuid AND provider_id=$2::uuid")
        .bind(A).bind(&source).execute(&mut *rollback).await?;
    rollback.rollback().await?;
    for page in &pages {
        assert_eq!(
            read(f, &page.query, Some(&page.cursor)).await?.accounts[0].principal_id,
            page.next_principal
        );
    }
    actor_binding(f, &pages[0].query, &pages[0].cursor, reader).await?;
    latest_missing(f, federation, selected, &pages).await
}

async fn latest_missing(
    f: &Fixture,
    federation: &Federation,
    selected: &ProviderView,
    pages: &[SavedPage],
) -> Result<()> {
    let source = selected.id.to_string();
    *f.oidc
        .department
        .lock()
        .map_err(|_| anyhow::anyhow!("department fixture"))? = UpstreamDepartmentSnapshot::Missing;
    observe(f, federation, selected, "alice").await?;
    for page in &pages[1..] {
        rejects(f, f.actor().await?, &page.query, &page.cursor).await?;
    }
    assert_eq!(
        read(f, &pages[0].query, Some(&pages[0].cursor))
            .await?
            .accounts[0]
            .principal_id,
        pages[0].next_principal
    );
    let missing = AccountQuery::parse(
        Some("departmentStatus==claim_missing"),
        None,
        Some("departmentSnapshot"),
        Some(&source),
        8,
    )?;
    let rows = read(f, &missing, None).await?.accounts;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].department_snapshot, None);
    let match_leaf = AccountQuery::parse(Some("department==leaf"), None, None, Some(&source), 8)?;
    assert_eq!(read(f, &match_leaf, None).await?.accounts.len(), 1);
    Ok(())
}

async fn profile_projection(f: &Fixture) -> Result<()> {
    use rss_identity_core::profile::{Extensions, LocalProfile};
    use rss_identity_postgres::{ProfileChange, ProfileOperationId};
    f.store
        .update_local_profile(
            f.actor().await?,
            f.key,
            ProfileChange {
                operation_id: ProfileOperationId::now(),
                expected_revision: 0,
                value: Some(LocalProfile {
                    display_name: Some("Alice 林".into()),
                    username: None,
                    email: Some("alice@example.test".into()),
                    extensions: Extensions::try_from(serde_json::json!({}))?,
                    max_age_seconds: 3600,
                }),
            },
            deadline(),
        )
        .await?;
    f.login().await?;
    let q = AccountQuery::parse(
        Some("email=icontains=EXAMPLE"),
        Some("-displayName"),
        Some("displayName,email,profileStatus,enabled,memberActive,hasLocalPassword"),
        Some("local"),
        1,
    )?;
    let page = read(f, &q, None).await?;
    let row = page.accounts.first().context("local profile")?;
    assert_eq!(row.principal_id, f.key.principal.as_uuid().to_string());
    assert_eq!(row.display_name.as_deref(), Some("Alice 林"));
    assert_eq!(row.email.as_deref(), Some("alice@example.test"));
    assert_eq!(row.profile_status, "available");
    assert!(row.enabled && row.member_active && row.has_local_password);
    Ok(())
}

async fn projection(f: &Fixture, source: &str, tree: &DepartmentSnapshot) -> Result<()> {
    for (filter, count) in [
        ("department==root", 0),
        ("department==leaf", 2),
        ("departmentSubtree==root", 2),
        ("departmentSubtree==root;departmentSubtree==absent", 0),
        ("departmentSubtree==absent,departmentSubtree==leaf", 2),
        (
            "login==admin,(departmentSubtree==leaf;departmentSubtree==absent)",
            1,
        ),
    ] {
        let q = AccountQuery::parse(
            Some(filter),
            None,
            Some("departmentStatus"),
            Some(source),
            8,
        )?;
        let page = read(f, &q, None).await?;
        assert_eq!(page.fields, q.fields());
        assert_eq!(page.accounts.len(), count, "{filter}");
        assert!(
            page.accounts
                .iter()
                .all(|r| r.department_snapshot.is_none())
        );
    }
    let q = AccountQuery::parse(
        Some("department==leaf"),
        None,
        Some("departmentSnapshot"),
        Some(source),
        1,
    )?;
    let page = read(f, &q, None).await?;
    assert_eq!(page.accounts[0].department_snapshot.as_ref(), Some(tree));
    let second = read(f, &q, Some(&page.next_cursor.context("second snapshot")?)).await?;
    assert_eq!(second.accounts[0].department_snapshot.as_ref(), Some(tree));
    assert!(second.next_cursor.is_none());

    Ok(())
}

async fn assert_pages(
    f: &Fixture,
    query: &AccountQuery,
    expected: &[Uuid],
    federated: &[Uuid],
) -> Result<()> {
    let mut cursor = None;
    for (index, id) in expected.iter().enumerate() {
        let page = read(f, query, cursor.as_deref()).await?;
        let [row] = page.accounts.as_slice() else {
            anyhow::bail!("expected one account")
        };
        assert_eq!(row.principal_id, id.to_string());
        assert_eq!(row.has_local_password, !federated.contains(id));
        assert_eq!(row.login.is_none(), federated.contains(id));
        cursor = page.next_cursor;
        assert_eq!(cursor.is_some(), index + 1 < expected.len());
    }
    Ok(())
}

async fn ordered_pages(f: &Fixture, reader: Uuid, mut federated: [Uuid; 2]) -> Result<()> {
    let admin = f.key.principal.as_uuid();
    federated.sort();
    let mut ids = [admin, reader, federated[0], federated[1]];
    ids.sort();
    for sort in ["principalId", "-principalId"] {
        let query = AccountQuery::parse(Some("enabled==true"), Some(sort), None, None, 1)?;
        assert_pages(f, &query, &ids, &federated).await?;
        ids.reverse();
    }

    // Both logins are NULL in the last group. All ordering fields are hidden by the projection.
    let mixed = |sort| AccountQuery::parse(None, Some(sort), Some("memberActive"), None, 1);
    let expected = [admin, reader, federated[0], federated[1]];
    assert_pages(f, &mixed("-enabled,login")?, &expected, &federated).await?;

    // The second local account must have a greater UUID, despite the descending UUID tie-breaker.
    let (sort, first, second) = if admin < reader {
        ("login,-principalId", admin, reader)
    } else {
        ("-login,-principalId", reader, admin)
    };
    let expected = [first, second, federated[1], federated[0]];
    assert_pages(f, &mixed(sort)?, &expected, &federated).await?;
    assert_pages(f, &mixed("principalId,login")?, &ids, &federated).await?;

    let filter = format!(
        "principalId=icontains={}",
        reader.to_string().to_ascii_uppercase()
    );
    let search = AccountQuery::parse(Some(&filter), None, None, None, 1)?;
    assert_pages(f, &search, &[reader], &federated).await
}

async fn actor_binding(
    f: &Fixture,
    q: &AccountQuery,
    cursor: &str,
    reader: rss_identity_core::account::AccountKey,
) -> Result<()> {
    f.policy
        .managers
        .write()
        .map_err(|_| anyhow::anyhow!("policy fixture"))?
        .push(reader);
    for (who, name) in [
        (reader, "reader"),
        (f.key, "admin"),
        (f.system_key, "platform"),
    ] {
        f.reset_attempts().await?;
        let binding = binding(who.tenant);
        let login = f
            .store
            .login_local(binding, login(name), password(), source(), None, deadline())
            .await?;
        let actor = f
            .store
            .inspect_session(binding, oidc::secret(&login), deadline())
            .await?;
        rejects(f, actor, q, cursor).await?;
    }
    for changed in [
        AccountQuery::parse(Some("enabled==true"), None, Some("principalId"), None, 1)?,
        AccountQuery::parse(None, Some("login"), Some("principalId"), None, 1)?,
        AccountQuery::parse(None, None, Some("memberActive"), None, 1)?,
    ] {
        rejects(f, f.actor().await?, &changed, cursor).await?;
    }
    let mut bytes = URL_SAFE_NO_PAD.decode(cursor)?;
    bytes[0] ^= 1;
    rejects(f, f.actor().await?, q, &URL_SAFE_NO_PAD.encode(bytes)).await?;
    Ok(())
}

async fn off_page_window(f: &Fixture, source: &str, session: uuid::Uuid) -> Result<()> {
    let q = AccountQuery::parse(
        Some("login=isnotnull=true"),
        Some("login"),
        Some("departmentStatus"),
        Some(source),
        1,
    )?;
    let original: serde_json::Value = sqlx::query_scalar(
        "SELECT auth_facts FROM identity_authority.sessions WHERE session_id=$1",
    )
    .bind(session)
    .fetch_one(&f.owner)
    .await?;
    for future in [true, false] {
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&f.owner)
                .await?;
        let (start, end) = if future {
            (now + 25, now + 80)
        } else {
            (now - 25, now + 30)
        };
        sqlx::query("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(jsonb_set(auth_facts,'{department_snapshot,observed_at}',to_jsonb($2::bigint)),'{department_snapshot,expires_at}',to_jsonb($3::bigint)) WHERE session_id=$1")
            .bind(session).bind(start).bind(end).execute(&f.owner).await?;
        let page = read(f, &q, None).await?;
        assert_eq!(page.accounts[0].login.as_deref(), Some("admin"));
        let bytes = URL_SAFE_NO_PAD.decode(page.next_cursor.context("expected next account")?)?;
        let payload: serde_json::Value = serde_json::from_slice(&bytes[32..])?;
        assert_eq!(payload["expires"], if future { start } else { end });
    }
    sqlx::query("UPDATE identity_authority.sessions SET auth_facts=$2 WHERE session_id=$1")
        .bind(session)
        .bind(original)
        .execute(&f.owner)
        .await?;
    Ok(())
}

async fn deadline_during_page(
    f: &Fixture,
    target: uuid::Uuid,
    source: &str,
    off_page: uuid::Uuid,
) -> Result<()> {
    let session = f.login().await?;
    let end:i64=sqlx::query_scalar("UPDATE identity_authority.sessions SET idle_expires_at=floor(extract(epoch FROM clock_timestamp()))::bigint+5 WHERE session_id=$1 RETURNING idle_expires_at")
        .bind(session.view().id.as_uuid()).fetch_one(&f.owner).await?;
    let binding = binding(f.key.tenant);
    let actor = f
        .store
        .inspect_session(binding, oidc::secret(&session), deadline())
        .await?;
    let q = AccountQuery::parse(
        Some("login=isnotnull=true"),
        Some("login"),
        Some("principalId,departmentStatus"),
        Some(source),
        1,
    )?;
    let cursor = f
        .store
        .list_accounts(actor, q.clone(), None, deadline())
        .await?
        .next_cursor
        .context("second page")?;
    let renewed = f
        .store
        .authenticate_session(binding, oidc::secret(&session), deadline())
        .await?;
    ensure!(renewed.view().idle_expires_at > end);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION public.wait_page() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(3374); RETURN true; END $$;
        CREATE POLICY wait_page ON identity_authority.local_credentials AS RESTRICTIVE FOR SELECT USING (CASE WHEN principal_id='{target}'::uuid THEN public.wait_page() ELSE true END)"))).execute(&f.owner).await?;
    cross_page_boundary(f, renewed, q.clone(), Some(cursor), end).await?;

    fresh_page_deadlines(f, source, off_page, q).await
}

async fn off_page_expiry(f: &Fixture, session: Uuid) -> Result<i64> {
    Ok(sqlx::query_scalar("UPDATE identity_authority.sessions SET auth_facts=jsonb_set(auth_facts,'{department_snapshot,expires_at}',to_jsonb(floor(extract(epoch FROM clock_timestamp()))::bigint+5)) WHERE session_id=$1 RETURNING (auth_facts #>> '{department_snapshot,expires_at}')::bigint")
        .bind(session).fetch_one(&f.owner).await?)
}

async fn fresh_page_deadlines(
    f: &Fixture,
    source: &str,
    off_page: Uuid,
    q: AccountQuery,
) -> Result<()> {
    // Filtered-out Bob is the sole transition. Cross it on both a populated and an empty page.
    let end = off_page_expiry(f, off_page).await?;
    let cursor = first(f, &q).await?;
    cross_page_boundary(f, f.actor().await?, q.clone(), None, end).await?;
    rejects(f, f.actor().await?, &q, &cursor).await?;
    let end = off_page_expiry(f, off_page).await?;
    let empty = AccountQuery::parse(
        Some("login=icontains=no-such-login"),
        Some("login"),
        Some("departmentStatus"),
        Some(source),
        1,
    )?;
    cross_page_boundary(f, f.actor().await?, empty.clone(), None, end).await?;
    ensure!(read(f, &empty, None).await?.accounts.is_empty());
    Ok(())
}

async fn cross_page_boundary(
    f: &Fixture,
    actor: AuthenticatedSession,
    q: AccountQuery,
    cursor: Option<String>,
    end: i64,
) -> Result<()> {
    let mut gate = f.owner.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock(3374)")
        .fetch_one(&mut *gate)
        .await?;
    let store = f.store.clone();
    let continued =
        tokio::spawn(async move { store.list_accounts(actor, q, cursor, deadline()).await });
    wait_for_blocked_backend(f, pid).await?;
    sqlx::query("SELECT pg_sleep(greatest(0,$1::bigint-extract(epoch FROM clock_timestamp()))::double precision)").bind(end).execute(&f.owner).await?;
    gate.commit().await?;
    ensure!(matches!(
        continued.await?,
        Err(AuthorityError::CursorInvalidated)
    ));
    Ok(())
}
