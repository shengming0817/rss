use rss_transactional_messaging::message::*;

#[test]
fn rust_authored_bytes_and_fingerprint_match_the_published_vector()
-> Result<(), Box<dyn std::error::Error>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    use rss_diag_context::CorrelationId;
    let item = MessageEnvelope::new(
        MessageId::parse("wire-complete")?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                rss_request_context::TenantId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")?,
                Timepoint::try_from(i64::MAX)?,
                MessagingDomain::parse("sql-wire")?,
                MessageRoute::parse("created")?,
                ContractIdentity::new(
                    ContractId::parse("wire.event-v1")?,
                    ContractVersion::from_major(u32::MAX)?,
                    SchemaDigest::parse(&format!("sha256:{}", "f".repeat(64)))?,
                ),
            ),
            MessageMetadataExtensions::new(
                Some(CorrelationId::parse("trace-1")?),
                Some(PartitionKey::parse("ключ")?),
                Some(MessageId::parse("cause-1")?),
                std::collections::BTreeMap::from([
                    ("a".into(), "".into()),
                    ("é".into(), "世界".into()),
                ]),
            ),
        ),
        vec![0, 127, 128, 255],
    );
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../message-wire-v1-vector.json"))?;
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(vector["canonical_hex"], hex(&item.canonical_bytes()));
    assert_eq!(
        vector["sha256"],
        hex(MessageFingerprint::of(&item).as_bytes())
    );
    Ok(())
}
