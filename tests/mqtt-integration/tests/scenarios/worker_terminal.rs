use crate::outbox::{Database, subscription, worker};
use crate::support::{self, FileStore, Timer};
use rss_mqtt::MqttDeliverySource;
use rss_transactional_messaging::{error::MessagingErrorKind, transport::DeliverySource};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn worker_retains_terminal_protocol_failure_after_stream_end() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(30), terminal()).await?
}
async fn terminal() -> anyhow::Result<()> {
    use rumqttc::mqttbytes::v5::{Packet, Publish, SubAck, SubscribeReasonCode};
    let database = Database::new().await?;
    let peer = support::wire::Peer::new().await?;
    let config = peer
        .config("worker-terminal")?
        .subscriptions(["outbox/events".into()])?;
    let (send, trigger) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut wire = peer.accept(false).await?;
        let Packet::Subscribe(subscribe) = wire.read().await? else {
            anyhow::bail!("expected subscribe")
        };
        wire.write(Packet::SubAck(SubAck {
            pkid: subscribe.pkid,
            return_codes: vec![SubscribeReasonCode::Success(rumqttc::QoS::AtLeastOnce)],
            properties: None,
        }))
        .await?;
        trigger.await?;
        wire.write(Packet::Publish(Publish::new(
            "outbox/events",
            rumqttc::QoS::AtMostOnce,
            vec![1],
            None,
        )))
        .await?;
        let _closed = wire.read().await;
        Ok::<_, anyhow::Error>(())
    });
    let clock = Arc::new(Timer::new());
    let (publisher, receiver, resource) =
        rss_mqtt::connect(config, clock.clone(), Arc::new(FileStore::new()?))?;
    publisher.wait_ready(Duration::from_secs(5)).await?;
    let source = Arc::new(MqttDeliverySource::new(receiver, subscription()?)?);
    let state = source.connection_state();
    let run = worker(source.clone(), &database, clock, CancellationToken::new())?;
    // Poll worker before releasing the scripted terminal packet, ensuring failure occurs in-stream.
    let result = tokio::join!(run, async {
        tokio::task::yield_now().await;
        send.send(()).map_err(|_| anyhow::anyhow!("server stopped"))
    });
    result.1?;
    assert_eq!(
        result
            .0
            .err()
            .ok_or_else(|| anyhow::anyhow!("worker accepted terminal failure"))?
            .kind(),
        MessagingErrorKind::Permanent
    );
    assert_eq!(
        *state.borrow(),
        rss_mqtt::ConnectionState::Failed(rss_mqtt::MqttError::UnsupportedQos)
    );
    assert!(
        source
            .deliveries(&subscription()?, std::num::NonZeroU16::MIN)
            .await
            .is_err()
    );
    server.await??;
    drop(resource);
    database.runtime.close().await;
    Ok(())
}
