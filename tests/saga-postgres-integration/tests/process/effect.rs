use anyhow::Result;
use redis::aio::MultiplexedConnection;
use rss_saga::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Input {
    pub login: crate::pg::Login,
    pub instance: uuid::Uuid,
    pub redis: String,
}
pub const READY: &str = "SAGA_EFFECT_ACKNOWLEDGED";
pub struct Remote {
    pub connection: MultiplexedConnection,
    pub worker: bool,
}
impl Remote {
    pub async fn open(url: &str, worker: bool) -> Result<Self> {
        Ok(Self {
            connection: redis::Client::open(url)?
                .get_multiplexed_async_connection()
                .await?,
            worker,
        })
    }
    pub async fn read(&self, key: &EffectKey) -> redis::RedisResult<Option<String>> {
        redis::cmd("GET")
            .arg(key.to_hex())
            .query_async(&mut self.connection.clone())
            .await
    }
}
impl Step for Remote {
    type Receipt = String;
    fn name(&self) -> &str {
        "one"
    }
    fn receipt_schema(&self) -> &str {
        "receipt.v1"
    }
    async fn execute(&self, c: EffectContext) -> EffectOutcome<String> {
        assert!(self.worker, "recovery executed the external effect again");
        let value = uuid::Uuid::new_v4().to_string();
        let stored: redis::RedisResult<Option<String>> = redis::cmd("SET")
            .arg(c.idempotency_key().to_hex())
            .arg(value)
            .arg("NX")
            .query_async(&mut self.connection.clone())
            .await;
        match stored {
            Ok(Some(status)) if status == "OK" => {}
            Ok(status) => {
                eprintln!("Redis SET NX did not insert: {status:?}");
                return EffectOutcome::Unknown;
            }
            Err(error) => {
                eprintln!("Redis SET NX failed: {:?}", error.kind());
                return EffectOutcome::Unknown;
            }
        }
        // A separate line also when the libtest harness prints the test name without a newline.
        println!("\n{READY}");
        std::future::pending().await
    }
    async fn probe(&self, c: EffectContext) -> ProbeOutcome<String> {
        match self.read(c.idempotency_key()).await {
            Ok(Some(value)) => ProbeOutcome::Applied(value),
            Ok(None) => ProbeOutcome::NotApplied,
            Err(error) => {
                eprintln!("Redis GET failed: {:?}", error.kind());
                ProbeOutcome::Unknown
            }
        }
    }
    async fn compensate(&self, _: EffectContext, _: String) -> EffectOutcome<()> {
        EffectOutcome::Unknown
    }
    async fn probe_compensation(&self, _: EffectContext, _: String) -> ProbeOutcome<()> {
        ProbeOutcome::Unknown
    }
}
