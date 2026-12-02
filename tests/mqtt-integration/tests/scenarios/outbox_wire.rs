use super::support::{self, FileStore, Timer, message};
use rss_transactional_messaging::{
    message::{MessageRoute, MessagingDomain},
    transport::Publisher,
};
use std::{sync::Arc, time::Duration};

#[tokio::test(flavor = "multi_thread")]
async fn unbound_domain_never_enters_the_protocol() -> anyhow::Result<()> {
    use rss_transactional_messaging::transport::{
        PublishFailureKind, PublishFailureStage, PublishOutcome,
    };
    use rumqttc::mqttbytes::v5::Packet;
    let peer = support::wire::Peer::new().await?;
    let config = peer.config("encode-only")?;
    let server = tokio::spawn(async move {
        let mut wire = peer.accept(false).await?;
        anyhow::ensure!(
            matches!(wire.read().await?, Packet::Disconnect(_)),
            "encoding must not enqueue PUBLISH"
        );
        Ok::<_, anyhow::Error>(())
    });
    let clock = Arc::new(Timer::new());
    let (publisher, _receiver, resource) =
        rss_mqtt::connect(config, clock.clone(), Arc::new(FileStore::new()?))?;
    publisher.wait_ready(Duration::from_secs(3)).await?;
    let adapter = rss_mqtt::MqttOutboxPublisher::new(
        publisher,
        rss_mqtt::MqttOutboxPlan::new(
            MessagingDomain::parse("unbound")?,
            [(
                MessageRoute::parse("created")?,
                rss_mqtt::MqttOutboxTopic::new("events")?,
            )],
        )?,
    );
    let result = adapter
        .publish(&message("encode-failure")?, support::deadline(&*clock))
        .await;
    assert!(
        matches!(result, PublishOutcome::DefinitelyNotPublished(f) if f.kind() == PublishFailureKind::Permanent && f.stage() == PublishFailureStage::Encode)
    );
    resource.shutdown(Duration::from_secs(3)).await?;
    server.await??;
    Ok(())
}
