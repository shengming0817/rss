//! Independent logins retain separate runtime ownership on the same component schema.
use super::*;
use rss_device_command_postgres::CommandClock;
use rss_transactional_messaging_postgres::PgTransactionFault;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independently_provisioned_logins_keep_atomic_transactions() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(180), async {
        let network = testkit::bridge_network("command-callers").await?;
        let postgres = testkit::postgres_tls(
            testkit::NetworkAttachment {
                network: network.name(),
                dns_name: "command-callers",
            },
            testkit::PgTlsServerIdentity::MatchingHost,
        )
        .await?;
        let original = setup(&postgres).await?;
        original.runtime.close().await;
        sqlx::raw_sql("CREATE ROLE device_peer LOGIN PASSWORD 'fixture-only' NOBYPASSRLS")
            .execute(&original.owner)
            .await?;
        grant_runtime(&original.owner, "device_peer").await?;
        let first = paired(original.config.clone(), &original.owner).await?;
        let second = paired(config(&postgres, "device_peer")?, &original.owner).await?;
        atomic(&first, "first-caller").await?;
        atomic(&second, "second-caller").await?;
        foreign(&first, &second).await?;
        foreign(&second, &first).await?;
        sqlx::raw_sql("CREATE ROLE \"Device Third\" LOGIN PASSWORD 'fixture-only' NOBYPASSRLS")
            .execute(&original.owner)
            .await?;
        grant_runtime(&original.owner, "Device Third").await?;
        atomic(&first, "after-grant").await?;
        let third = paired(config(&postgres, "Device Third")?, &original.owner).await?;
        atomic(&third, "third-caller").await?;
        for fixture in [&first, &second, &third] {
            fixture.runtime.close().await;
        }
        original.owner.close().await;
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

fn config(fixture: &testkit::PgTlsFixture, role: &str) -> anyhow::Result<PgConfig> {
    let p = fixture.params();
    Ok(PgConfig::new(
        &p.host,
        p.port,
        &p.database,
        role,
        PgPassword::new("fixture-only"),
        PgPrivateCa::from_pem(fixture.ca_pem().as_bytes().to_vec())?,
    ))
}
async fn paired(config: PgConfig, owner: &PgPool) -> anyhow::Result<Fixture> {
    let (runtime, store, outbox) =
        stores_for(config.clone(), CommandClock::Postgres, BatchLimit::new(2)?).await?;
    Ok(Fixture {
        runtime,
        store,
        outbox,
        owner: owner.clone(),
        config,
    })
}
async fn snapshot(f: &Fixture) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,command_id) FROM rss_device_command.commands c),(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,device_id) FROM rss_device_command.authorities a),(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,message_id) FROM rss_transactional_messaging.outbox o))::text")
        .fetch_one(&f.owner).await?)
}
async fn atomic(f: &Fixture, name: &str) -> anyhow::Result<()> {
    let s = scope(TENANT)?;
    let c = Coordinate::new(1, 1)?;
    f.initialize(s, c).await?;
    rollback(f, &format!("{name}-rollback"), s, c).await?;
    f.queue(name, s, c).await?;
    let unknown = format!("{name}-unknown");
    commit_unknown(f, &unknown, s, c).await?;
    // A fresh, paired store reloads and exactly replays the original durable identity.
    let reopened = paired(f.config.clone(), &f.owner).await?;
    let stored = reopened
        .load(&unknown, s)
        .await?
        .ok_or_else(|| anyhow::anyhow!("committed command missing"))?;
    assert_eq!(reopened.queue(&unknown, s, c).await?, stored);
    for id in [name, unknown.as_str()] {
        assert_single(f, id).await?;
    }
    reopened.publish().await?;
    assert!(
        reopened
            .recover(s)
            .await?
            .commands
            .iter()
            .any(|command| command.spec().id().as_str() == unknown
                && command.status() == Status::Published)
    );
    reopened.runtime.close().await;
    Ok(())
}

async fn rollback(f: &Fixture, name: &str, s: Scope, c: Coordinate) -> anyhow::Result<()> {
    let store = f.store.clone();
    let request = spec(name, s, c)?;
    let msg = message(name, s.tenant())?;
    let attempt = f
        .runtime
        .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
            Box::pin(async move {
                store.queue(tx, request, Delivery::Outbox(msg)).await?;
                Err::<(), PgError>(sqlx::Error::PoolTimedOut.into())
            })
        })
        .await;
    assert_eq!(status(attempt), "rolled-back");
    assert_eq!(f.count("commands", name).await?, 0);
    assert_eq!(f.count("outbox", &format!("dispatch.{name}")).await?, 0);
    Ok(())
}

async fn commit_unknown(f: &Fixture, name: &str, s: Scope, c: Coordinate) -> anyhow::Result<()> {
    let request = spec(name, s, c)?;
    let msg = message(name, s.tenant())?;
    let store = f.store.clone();
    f.runtime
        .inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    let attempt = f
        .runtime
        .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
            Box::pin(async move { store.queue(tx, request, Delivery::Outbox(msg)).await })
        })
        .await;
    assert_eq!(status(attempt), "unknown");
    Ok(())
}

async fn assert_single(f: &Fixture, name: &str) -> anyhow::Result<()> {
    assert_eq!(f.count("commands", name).await?, 1);
    assert_eq!(f.count("outbox", &format!("dispatch.{name}")).await?, 1);
    Ok(())
}

async fn foreign(owner: &Fixture, other: &Fixture) -> anyhow::Result<()> {
    let before = snapshot(owner).await?;
    let s = scope(TENANT)?;
    let outbox = owner.outbox.clone();
    let constructor = other
        .runtime
        .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
            Box::pin(async move {
                PgStore::new(
                    tx,
                    outbox.writer().clone(),
                    CommandClock::Postgres,
                    BatchLimit::default(),
                )
                .await
            })
        })
        .await;
    assert!(committed(constructor).is_err());
    let store = owner.store.clone();
    let request = spec("foreign-caller", s, Coordinate::new(1, 1)?)?;
    let msg = message("foreign-caller", s.tenant())?;
    let operation = other
        .runtime
        .local_tx(crate::execution(s.tenant(), 1), budget()?, move |tx| {
            Box::pin(async move { store.queue(tx, request, Delivery::Outbox(msg)).await })
        })
        .await;
    assert!(committed(operation).is_err());
    let store = owner.store.clone();
    let request = spec("foreign-tenant", s, Coordinate::new(1, 1)?)?;
    let msg = message("foreign-tenant", s.tenant())?;
    let tenant = owner
        .runtime
        .local_tx(
            crate::execution(scope(OTHER)?.tenant(), 1),
            budget()?,
            move |tx| {
                Box::pin(async move { store.queue(tx, request, Delivery::Outbox(msg)).await })
            },
        )
        .await;
    assert!(committed(tenant).is_err());
    assert_eq!(snapshot(owner).await?, before);
    Ok(())
}
