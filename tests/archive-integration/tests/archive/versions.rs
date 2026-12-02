use crate::s3::{self, Wall};
use anyhow::{Context, Result};
use aws_sdk_s3::{
    primitives::{ByteStream, DateTime},
    types::ObjectLockMode,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rss_examples::recovery::deadline;
use rss_transactional_messaging_recovery::archive::*;
use rss_transactional_messaging_recovery_s3::Clock;
fn prepared(key: &str, bytes: &[u8], until: i64) -> Result<Prepared> {
    Ok(Prepared {
        bytes: bytes.to_vec(),
        object: Object {
            key: key.into(),
            length: bytes.len() as u64,
            version: None,
            checksum: ring::digest::digest(&ring::digest::SHA256, bytes)
                .as_ref()
                .try_into()?,
            retain_until: until,
        },
    })
}
async fn write_version(s: &testkit::S3ArchiveFixture, p: &Prepared) -> Result<String> {
    let out = s
        .workload_client()?
        .put_object()
        .bucket(s.archive_bucket())
        .key(&p.object.key)
        .body(ByteStream::from(p.bytes.clone()))
        .checksum_sha256(STANDARD.encode(p.object.checksum))
        .object_lock_mode(ObjectLockMode::Compliance)
        .object_lock_retain_until_date(DateTime::from_secs(p.object.retain_until))
        .send()
        .await?;
    Ok(out.version_id().context("versioned PUT")?.into())
}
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
