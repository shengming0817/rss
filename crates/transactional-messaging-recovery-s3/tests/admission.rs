use aws_sdk_s3::{
    Client,
    config::{
        Credentials, Region,
        http::{HttpRequest, HttpResponse},
        retry::RetryConfig,
    },
};
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn,
};
use rss_transactional_messaging::policy::OperationDeadline;
use rss_transactional_messaging_recovery::archive::Error;
use rss_transactional_messaging_recovery_s3::{Clock, Unverified};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
enum Missing {
    Versioning,
    ObjectLock,
}
impl HttpConnector for Missing {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        // One prerequisite is absent. All other bucket queries report the required posture.
        // Reaching the write canary produces a distinguishable Unavailable.
        let (status, body) = if request.uri().contains("versioning") {
            (
                200,
                match self {
                    Self::Versioning => {
                        "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"
                    }
                    Self::ObjectLock => {
                        "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
                    }
                },
            )
        } else if request.uri().contains("object-lock") {
            (
                200,
                match self {
                    Self::ObjectLock => "<ObjectLockConfiguration/>",
                    Self::Versioning => {
                        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
                    }
                },
            )
        } else {
            (503, "<Error><Code>ServiceUnavailable</Code></Error>")
        };
        HttpConnectorFuture::new(async move {
            Ok(HttpResponse::new(
                status.try_into().map_err(|e| {
                    aws_smithy_runtime_api::client::result::ConnectorError::other(Box::new(e), None)
                })?,
                body.into(),
            ))
        })
    }
}
struct Fixed;
impl Clock for Fixed {
    fn unix_seconds(&self) -> i64 {
        1_800_000_000
    }
}

#[tokio::test]
async fn each_missing_bucket_capability_prevents_canary_writes() -> Result<(), Error> {
    for missing in [Missing::Versioning, Missing::ObjectLock] {
        let config = aws_sdk_s3::Config::builder()
            .behavior_version_latest()
            .region(Region::new("us-east-1"))
            .endpoint_url("https://s3.example.invalid")
            .force_path_style(true)
            .credentials_provider(Credentials::new("test", "test", None, None, "fixture"))
            .retry_config(RetryConfig::disabled())
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(missing)
            }))
            .build();
        let decision = Unverified::new(Client::from_conf(config), "archive".into())?
            .verify(
                &Fixed,
                OperationDeadline::from_remaining(Duration::from_secs(5)),
            )
            .await;
        assert_eq!(decision.err(), Some(Error::StorageContract), "{missing:?}");
    }
    Ok(())
}
