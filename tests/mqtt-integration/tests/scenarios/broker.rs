use super::support::{self, FileStore, Timer};
use rss_mqtt::PublishRequest;
use rss_transactional_messaging::transport::PublishOutcome;
use std::{sync::Arc, time::Duration};

#[tokio::test(flavor = "multi_thread")]
async fn shared_mqtt_tls_and_credentials_fail_closed() -> anyhow::Result<()> {
    let fixture = testkit::shared_mqtt_tls().await?;
    for (id, wrong_ca, client_auth, password) in [
        ("wrong-ca", true, true, "fixture-only"),
        ("no-cert", false, false, "fixture-only"),
        ("wrong-password", false, true, "incorrect"),
    ] {
        let config = rss_mqtt::MqttConfig::new(
            "localhost",
            fixture.port(),
            format!("rss-{}-{id}", std::process::id()),
            "tls",
            support::tls(&fixture, wrong_ca, client_auth)?,
            rss_mqtt::Limits::new(2, 2, 2, 1024)?,
        )?
        .credentials("mqtt", password.as_bytes().to_vec())?;
        let (publisher, _receiver, resource) =
            rss_mqtt::connect(config, Arc::new(Timer::new()), Arc::new(FileStore::new()?))?;
        let error = publisher
            .wait_ready(Duration::from_secs(2))
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid TLS/auth accepted"))?;
        assert!(!format!("{error:?} {error}").contains(password));
        drop(resource);
    }
    let wrong_host = testkit::exclusive_mqtt_tls(false).await?;
    let (publisher, _receiver, resource) = rss_mqtt::connect(
        support::config(&wrong_host, "wrong-host", vec![])?,
        Arc::new(Timer::new()),
        Arc::new(FileStore::new()?),
    )?;
    assert!(publisher.wait_ready(Duration::from_secs(2)).await.is_err());
    drop(resource);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_mqtt_receive_maximum_applies_to_deliveries_held_by_the_caller() -> anyhow::Result<()>
{
    let fixture = testkit::shared_mqtt_tls().await?;
    let clock = Arc::new(Timer::new());
    let config = rss_mqtt::MqttConfig::new(
        "localhost",
        fixture.port(),
        format!("backpressure-{}", std::process::id()),
        "integration",
        support::tls(&fixture, false, true)?,
        rss_mqtt::Limits::new(4, 1, 4, 4096)?,
    )?
    .credentials("mqtt", b"fixture-only".to_vec())?
    .subscriptions(vec!["pressure".into()])?;
    let (publisher, mut receiver, resource) =
        rss_mqtt::connect(config, clock.clone(), Arc::new(FileStore::new()?))?;
    publisher.wait_ready(Duration::from_secs(5)).await?;
    for body in [b"one", b"two"] {
        assert!(matches!(
            publisher
                .publish(
                    PublishRequest::new("pressure", body.to_vec())?,
                    support::deadline(&*clock)
                )
                .await,
            PublishOutcome::Confirmed(())
        ));
    }
    let first = receiver
        .next()
        .await?
        .ok_or_else(|| anyhow::anyhow!("first"))?;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), receiver.next())
            .await
            .is_err()
    );
    first
        .into_parts()
        .1
        .ack_after_durable_handoff(support::deadline(&*clock))
        .await?;
    let second = tokio::time::timeout(Duration::from_secs(3), receiver.next())
        .await??
        .ok_or_else(|| anyhow::anyhow!("second"))?;
    assert_eq!(second.payload(), b"two");
    second
        .into_parts()
        .1
        .ack_after_durable_handoff(support::deadline(&*clock))
        .await?;
    resource.shutdown(Duration::from_secs(3)).await?;
    Ok(())
}

#[tokio::test]
async fn shared_mqtt_broker_smoke() -> anyhow::Result<()> {
    let fixture = testkit::shared_mqtt_tls().await?;
    let clock = std::sync::Arc::new(super::support::Timer::new());
    let store = std::sync::Arc::new(super::support::FileStore::new()?);
    let config = super::support::config(&fixture, "smoke", vec!["smoke/events".into()])?;
    let (publisher, mut receiver, resource) = rss_mqtt::connect(config, clock.clone(), store)?;
    publisher
        .wait_ready(std::time::Duration::from_secs(5))
        .await?;
    let outcome = publisher
        .publish(
            rss_mqtt::PublishRequest::new("smoke/events", b"test".to_vec())?,
            super::support::deadline(&*clock),
        )
        .await;
    assert!(matches!(
        outcome,
        rss_transactional_messaging::transport::PublishOutcome::Confirmed(())
    ));
    let delivery = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.next())
        .await??
        .ok_or_else(|| anyhow::anyhow!("delivery missing"))?;
    assert_eq!(delivery.payload(), b"test");
    delivery
        .into_parts()
        .1
        .ack_after_durable_handoff(super::support::deadline(&*clock))
        .await?;
    resource.shutdown(std::time::Duration::from_secs(5)).await?;
    Ok(())
}
