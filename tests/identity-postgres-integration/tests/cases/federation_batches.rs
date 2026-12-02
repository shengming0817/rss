use crate::{
    lock::waiting_backend,
    providers::{ids, seed},
    support::*,
    upstream::{ScriptedOidc, service},
};
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::AuthorityError;
use uuid::Uuid;
async fn events(f: &Fixture) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM rss_audit.records WHERE tenant_id=$1::uuid")
            .bind(A)
            .fetch_one(&f.owner)
            .await?,
    )
}
async fn coordinates(f: &Fixture) -> Result<Vec<(i64, i64, Vec<u8>)>> {
    Ok(sqlx::query_as("SELECT config_version,revocation_epoch,assurance_profile FROM identity_authority.providers WHERE tenant_id=$1::uuid ORDER BY provider_id").bind(A).fetch_all(&f.owner).await?)
}
#[tokio::test]
async fn second_batch_failure_rolls_back_its_entire_prefix() -> Result<()> {
    run(
        Integrity::Plain,
        Some(ScriptedOidc::new(true)),
        partial_batch,
    )
    .await
}

async fn partial_batch(f: &Fixture) -> Result<()> {
    seed(f, &ids(10), true).await?;
    let s = service(f);
    let scope = binding(f.key.tenant);
    let before = events(f).await?;
    sqlx::raw_sql("CREATE SEQUENCE public.audit_attempt; CREATE FUNCTION public.reject_tenth() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        BEGIN IF nextval('public.audit_attempt')=10 THEN RAISE EXCEPTION 'fixture audit rejection'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER reject_tenth BEFORE INSERT ON rss_audit.records FOR EACH ROW EXECUTE FUNCTION public.reject_tenth()").execute(&f.owner).await?;
    ensure!(matches!(
        s.reconcile_assurance_profiles(scope, deadline()).await,
        Err(AuthorityError::RolledBack(_))
    ));
    let rows = coordinates(f).await?;
    let changed = (2, 2, vec![1; 32]);
    let original = (1, 1, vec![0; 32]);
    ensure!(rows == [vec![changed.clone(); 8], vec![original; 2]].concat());
    ensure!(events(f).await? == before + 8);
    sqlx::query("DROP TRIGGER reject_tenth ON rss_audit.records")
        .execute(&f.owner)
        .await?;
    s.reconcile_assurance_profiles(scope, deadline()).await?;
    ensure!(coordinates(f).await? == vec![changed; 10] && events(f).await? == before + 10);
    Ok(())
}
#[tokio::test]
async fn edit_after_scan_is_preserved_and_next_pass_sees_earlier_insert() -> Result<()> {
    run(
        Integrity::Plain,
        Some(ScriptedOidc::new(true)),
        edit_during_scan,
    )
    .await
}

#[allow(
    clippy::cognitive_complexity,
    reason = "one controlled interleaving with observations before and after the cursor passes"
)]
async fn edit_during_scan(f: &Fixture) -> Result<()> {
    let candidates = ids(2);
    seed(f, &candidates, true).await?;
    let before = events(f).await?;
    let mut editor = f.owner.begin().await?;
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM identity_authority.tenants WHERE tenant_id=$1::uuid FOR UPDATE").bind(A).fetch_one(&mut *editor).await?;
    let s = service(f);
    let scope = binding(f.key.tenant);
    tokio::try_join!(
        async {
            s.reconcile_assurance_profiles(scope, deadline()).await?;
            anyhow::Ok(())
        },
        async {
            waiting_backend(f, pid).await?;
            sqlx::query("UPDATE identity_authority.providers SET config_version=3,revocation_epoch=3,assurance_profile=$2 WHERE provider_id=$1").bind(candidates[0]).bind([1u8;32].as_slice()).execute(&mut *editor).await?;
            sqlx::query("INSERT INTO identity_authority.providers SELECT tenant_id,$2,1,1,true,settings,$3,1 FROM identity_authority.providers WHERE provider_id=$1").bind(candidates[0]).bind(Uuid::from_u128(1)).bind([0u8;32].as_slice()).execute(&mut *editor).await?;
            editor.commit().await?;
            anyhow::Ok(())
        }
    )?;
    let edited = (3, 3, vec![1; 32]);
    let synced = (2, 2, vec![1; 32]);
    ensure!(
        coordinates(f).await? == vec![(1, 1, vec![0; 32]), edited.clone(), synced.clone()]
            && events(f).await? == before + 1
    );
    s.reconcile_assurance_profiles(scope, deadline()).await?;

    ensure!(
        coordinates(f).await? == vec![synced.clone(), edited, synced]
            && events(f).await? == before + 2
    );
    let after = coordinates(f).await?;
    s.reconcile_assurance_profiles(scope, deadline()).await?;
    ensure!(coordinates(f).await? == after && events(f).await? == before + 2);
    Ok(())
}
