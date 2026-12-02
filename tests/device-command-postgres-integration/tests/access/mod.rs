use super::support::*;
use anyhow::{Result, ensure};
use rss_device_command::*;
use rss_device_command_postgres::{CommandClock, PgStore};
use rss_transactional_messaging::error::MessagingErrorKind;
#[tokio::test]
async fn independent_logins_and_tenant_visibility() -> Result<()> {
    run(async |db| {
        let mut provision = db.owner.begin().await?;
        sqlx::raw_sql(
            "CREATE ROLE device_peer LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'fixture-only'",
        )
        .execute(&mut *provision)
        .await?;
        grant(&mut provision, "device_peer").await?;
        provision.commit().await?;
        let peer = Caller::connect(db.pg, "device_peer", DOMAIN, BatchLimit::default()).await?;
        let first = scope(TENANT, DEVICE)?;
        let second = scope(OTHER, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(first, coord).await?;
        db.caller.queue("first", first, coord, direct()).await?;
        peer.initialize(second, coord).await?;
        let dispatch = message("peer-dispatch",second,DOMAIN,b"peer")?;
        let domain=dispatch.envelope().metadata().domain().clone();
        let id=dispatch.envelope().id().clone();
        let fingerprint=dispatch.fingerprint();
        let persisted = peer.queue("peer", second, coord, Delivery::Outbox(dispatch)).await?;
        assert_eq!(peer.load("peer",second).await?,Some(persisted));
        let writer=peer.writer.clone();
        let published=peer.attempt(second,move |_,tx|Box::pin(async move{
            writer.is_published(tx, &domain,&id,fingerprint).await
        })).await?.into_result()?;
        assert!(!published);
        for (caller,login) in [(&db.caller,"device_runtime"),(&peer,"device_peer")] {
            let (session, excess) = caller.attempt(first, |_,tx| Box::pin(async move {
                tx.with_connection(|conn| Box::pin(async move {
                    sqlx::query_as::<_,(String,bool)>("SELECT session_user::text,
                      pg_has_role(current_user,'device_owner','MEMBER') OR EXISTS (
                      SELECT FROM (VALUES ('rss_device_command.commands'),('rss_device_command.authorities')) t(rel)
                      WHERE has_table_privilege(current_user,rel,'INSERT,UPDATE,DELETE,TRUNCATE'))")
                      .fetch_one(conn).await
                })).await
            })).await?.into_result()?;
            assert_eq!(session,login);
            assert!(!excess,"{login} can bypass the store's write functions");
        }
        let denied=db.caller.attempt(first, |_,tx| Box::pin(async move {
            tx.with_connection(|conn| Box::pin(async move {
                sqlx::query("SELECT rss_device_command.initialize($1::uuid,$2::uuid,1,1)")
                    .bind(OTHER).bind(PEER_DEVICE).execute(conn).await.map(|_|())

            })).await
        })).await?;
        let failure=failed_as(denied,"rolled-back","cross-tenant definer write")?;
        ensure!(matches!(failure.error(),rss_transactional_messaging_postgres::PgError::PermissionDenied(_)),"{failure}");
        let unauthorized:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_device_command.authorities WHERE tenant_id=$1::uuid AND device_id=$2::uuid)")
            .bind(OTHER).bind(PEER_DEVICE).fetch_one(&db.owner).await?;
        assert!(!unauthorized);
        for caller in [&db.caller,&peer] {
        for (s, want) in [(first, "first"), (second, "peer")] {
            let rows = caller
                .attempt(s, |_, tx| {
                    Box::pin(async move {
                        tx.with_connection(|c| {
                            Box::pin(async move {
                                sqlx::query_scalar::<_, String>(
                                    "SELECT command_id FROM rss_device_command.commands",
                                )
                                .fetch_all(c)
                                .await
                            })
                        })
                        .await
                    })
                })
                .await?
                .into_result()?;
            assert_eq!(rows, [want]);
            let other=if s==first {second} else {first};
            let id=CommandId::parse(if s==first {"peer"} else {"first"})?;
            let wrong=caller.attempt(s,move |store,tx|Box::pin(async move{store.load(tx,other,&id).await})).await?;
            let failure=failed_as(wrong,"rolled-back","typed load with foreign tenant")?;
            ensure!(failure.error().kind()==MessagingErrorKind::OwnershipLost,"{failure}");
        }
        }
        peer.runtime.close().await;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn same_login_cannot_reuse_another_runtime_transaction() -> Result<()> {
    run(async |db| {
        let s = scope(TENANT, DEVICE)?;
        let coord = Coordinate::new(1, 1)?;
        db.caller.initialize(s, coord).await?;
        let peer = Caller::connect(db.pg, "device_runtime", DOMAIN, BatchLimit::default()).await?;
        let writer = db.caller.writer.clone();
        let ctor = peer
            .attempt(s, move |_, tx| {
                Box::pin(async move {
                    PgStore::new(tx, writer, CommandClock::Postgres, BatchLimit::default())
                        .await
                        .map(drop)
                })
            })
            .await?;
        let failure = failed_as(ctor, "rolled-back", "foreign constructor accepted")?;
        ensure!(
            failure.error().kind() == MessagingErrorKind::Invariant,
            "{failure}"
        );
        let existing = db.caller.queue("existing", s, coord, direct()).await?;
        let foreign = db.caller.store.clone();
        let id = existing.spec().id().clone();
        let read = peer
            .attempt(s, move |_, tx| {
                Box::pin(async move { foreign.load(tx, s, &id).await })
            })
            .await?;
        let failure = failed_as(read, "rolled-back", "foreign read accepted")?;
        ensure!(
            failure.error().kind() == MessagingErrorKind::Invariant,
            "{failure}"
        );
        assert_eq!(db.caller.load("existing", s).await?, Some(existing));
        let foreign = db.caller.store.clone();
        let intent = spec("foreign", s, coord)?;
        let write = peer
            .attempt(s, move |_, tx| {
                Box::pin(async move { foreign.queue(tx, intent, direct()).await })
            })
            .await?;
        let failure = failed_as(write, "rolled-back", "foreign write accepted")?;
        ensure!(
            failure.error().kind() == MessagingErrorKind::Invariant,
            "{failure}"
        );
        assert_eq!(db.caller.load("foreign", s).await?, None);
        peer.runtime.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn schema_drift_is_rejected_on_the_correct_runtime() -> Result<()> {
    run(async |db|{
        let s=scope(TENANT,DEVICE)?;
        for (drift,restore) in [
            ("CREATE POLICY extra_deny ON rss_device_command.commands AS RESTRICTIVE USING(false)",
             "DROP POLICY extra_deny ON rss_device_command.commands"),
            ("ALTER FUNCTION rss_device_command.initialize(uuid,uuid,bigint,bigint) STRICT",
             "ALTER FUNCTION rss_device_command.initialize(uuid,uuid,bigint,bigint) CALLED ON NULL INPUT"),
        ] {
            sqlx::raw_sql(drift).execute(&db.owner).await?;
            let construct=||{
                let w=db.caller.writer.clone();
                db.caller.attempt(s,move |_,tx|Box::pin(async move {
                    PgStore::new(tx,w,CommandClock::Postgres,BatchLimit::default()).await.map(drop)
                }))
            };
            let failure=failed_as(construct().await?,"rolled-back",drift)?;
            ensure!(failure.error().kind()==MessagingErrorKind::Invariant,"{failure}");
            sqlx::raw_sql(restore).execute(&db.owner).await?;
            construct().await?.into_result()?;
        }
        Ok(())
    }).await
}
