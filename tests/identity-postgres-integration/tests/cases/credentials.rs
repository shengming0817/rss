use crate::{service_login::fence, support::*, upstream::*};
use anyhow::{Result, ensure};
use rss_audit_postgres::Integrity;
use rss_identity_postgres::CredentialKeys;
use std::sync::Arc;

#[tokio::test]
async fn key_rotation_obeys_the_owners_commit_and_rollback() -> Result<()> {
    run(Integrity::Plain, Some(ScriptedOidc::new(true)), async |f| {
        let old = service(f);
        enabled(f, &old).await?;
        let scope = binding(f.key.tenant);
        let keys = CredentialKeys::new(
            "next".into(),
            vec![("fixture".into(), [8; 32]), ("next".into(), [2; 32])],
        )?;
        let new = service_on(
            f.store.clone(),
            Arc::new(CredentialKeys::new(
                "next".into(),
                vec![("next".into(), [2; 32])],
            )?),
        );
        for commit in [false, true] {
            let mut tx = f.owner.begin().await?;
            fence(&mut tx, f.key.tenant).await?;
            ensure!(
                keys.reencrypt_tenant(&mut tx, f.store.instance(), f.key.tenant)
                    .await?
                    == 1
            );
            if commit {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            ensure!(old.check_credential_keys(scope, deadline()).await.is_ok() != commit);
            ensure!(new.check_credential_keys(scope, deadline()).await.is_ok() == commit);
        }
        Ok(())
    })
    .await
}
