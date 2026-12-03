use crate::s3::{self, Wall, prepared, write_version};
use anyhow::{Context, Result};
use rss_examples::recovery::deadline;
use rss_transactional_messaging_recovery::archive::*;
use rss_transactional_messaging_recovery_s3::Clock;
#[tokio::test]
async fn head_and_body_use_the_recorded_version_after_key_replacement() -> Result<()> {
    s3::run(90, async |s| {
        let store = s3::store(s).await?;
        let until = Wall.unix_seconds() + 600;
        let first = prepared("versions", b"old", until)?;
        let v1 = store.put(&first, deadline()?).await?;
        let second = prepared("versions", b"replacement", until + 200)?;
        let v2 = write_version(s, &second).await?;
        assert_ne!(v1.version.as_deref(), Some(&*v2));
        let latest = s
            .workload_client()?
            .head_object()
            .bucket(s.archive_bucket())
            .key("versions")
            .send()
            .await?;
        assert_eq!(latest.version_id(), Some(v2.as_str()));
        let read = store
            .inspect(&v1, true, deadline()?)
            .await?
            .context("missing original")?;
        assert!(read.compliance);
        assert_eq!(read.object, v1);
        assert_eq!(read.bytes.as_deref(), Some(first.bytes.as_slice()));
        s.assert_admin_cannot_delete_retained_version(
            "versions",
            v1.version.as_deref().context("first version")?,
        )
        .await?;
        Ok(())
    })
    .await
}
#[tokio::test]
async fn matching_bytes_with_shorter_compliance_lock_cannot_satisfy_retry() -> Result<()> {
    s3::run(90, async |s| {
        let store = s3::store(s).await?;
        let until = Wall.unix_seconds() + 600;
        let mut p = prepared("short-lock", b"same content", until)?;
        let old = store.put(&p, deadline()?).await?;
        let actual = store
            .inspect(&old, true, deadline()?)
            .await?
            .context("version")?;
        assert!(actual.compliance && actual.object.retain_until == until);
        p.object.retain_until += 600;
        assert!(matches!(
            store.put(&p, deadline()?).await,
            Err(Error::Evidence)
        ));
        Ok(())
    })
    .await
}
#[tokio::test]
async fn denied_version_read_cannot_confirm_absence() -> Result<()> {
    s3::run(90, async |s| {
        let store = s3::store(s).await?;
        let p = prepared("denied/object", b"retained", Wall.unix_seconds() + 600)?;
        let mut object = p.object.clone();
        object.version = Some(write_version(s, &p).await?);
        assert!(matches!(
            store.inspect(&object, true, deadline()?).await,
            Err(Error::StorageContract)
        ));
        object.key = "nonexistent".into();
        assert!(store.inspect(&object, true, deadline()?).await?.is_none());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn admission_requires_readable_versioning_and_object_lock() -> Result<()> {
    s3::run(90, async |s| {
        let bucket = s.create_unprotected_bucket().await?;
        for versioned in [false, true] {
            if versioned {
                s.enable_posture_versioning().await?;
            }
            let posture = s
                .workload_client()?
                .get_bucket_versioning()
                .bucket(bucket)
                .send()
                .await?;
            assert_eq!(
                posture.status() == Some(&aws_sdk_s3::types::BucketVersioningStatus::Enabled),
                versioned
            );
            if versioned {
                use aws_sdk_s3::error::ProvideErrorMetadata;
                let failure = s
                    .workload_client()?
                    .get_object_lock_configuration()
                    .bucket(bucket)
                    .send()
                    .await
                    .err()
                    .context("unexpected Object Lock configuration")?;
                assert_eq!(
                    failure.as_service_error().and_then(|error| error.code()),
                    Some("ObjectLockConfigurationNotFoundError")
                );
            }
            let rejected = rss_transactional_messaging_recovery_s3::Unverified::new(
                s.workload_client()?,
                bucket.into(),
            )?
            .verify(&Wall, deadline()?)
            .await;
            assert!(matches!(rejected, Err(Error::StorageContract)));
        }
        Ok(())
    })
    .await
}
