//! Ledger protocol and authentication invariants.
use rss_ledger::*;
use rss_request_context::TenantId;
fn scope() -> anyhow::Result<LedgerId> {
    Ok(LedgerId::new(
        TenantId::parse("10000000-0000-4000-8000-000000000001")?,
        ChainId::parse("chain")?,
    ))
}
fn signer() -> anyhow::Result<Authenticator> {
    Ok(Authenticator::new(KeyId::parse("key")?, vec![0x42; 32])?)
}
#[test]
fn links_and_idempotent_content() -> anyhow::Result<()> {
    let a = signer()?;
    let request = AppendRequest::new(
        scope()?,
        RecordId::parse("record")?,
        b"exact\0bytes".to_vec(),
    )?;
    let first = a.append(&request, None)?;
    assert_eq!(first.sequence().get(), 0);
    assert!(first.matches(&request));
    let second = a.append(
        &AppendRequest::new(scope()?, RecordId::parse("next")?, vec![])?,
        Some(&first),
    )?;
    assert_eq!(second.sequence().get(), 1);
    assert_eq!(
        a.verify_chain(&scope()?, &[first.clone(), second.clone()])?
            .count(),
        2
    );
    assert_eq!(
        a.verify_window(&scope()?, Some(&first), vec![second])?
            .verification()
            .count(),
        1
    );
    assert_eq!(a.verify_chain(&scope()?, &[])?.count(), 0);
    let empty = a.verify_window(&scope()?, None, vec![])?;
    assert!(!format!("{empty:?}").contains(&scope()?.tenant().to_string()));
    Ok(())
}
#[test]
fn malformed_boundaries_fail() -> anyhow::Result<()> {
    assert!(ChainId::parse("").is_err());
    assert!(RecordId::parse("a\0b").is_err());
    for length in [255, 256] {
        assert_eq!(KeyId::parse(&"x".repeat(length)).is_ok(), length == 255);
        assert_eq!(ChainId::parse(&"x".repeat(length)).is_ok(), length == 255);
    }
    assert!(RecordId::parse(&"é".repeat(257)).is_ok());
    assert!(RecordId::parse(&format!("{}a", "é".repeat(257))).is_err());
    assert!(Authenticator::new(KeyId::parse("key")?, vec![1; 31]).is_err());
    assert_eq!(
        Sequence::new(u64::MAX).next(),
        Err(Error::SequenceExhausted)
    );
    assert_eq!(EncodingVersion::parse(1), Err(Error::UnsupportedEncoding));
    let a = signer()?;
    let e = a.append(
        &AppendRequest::new(scope()?, RecordId::parse("r")?, vec![])?,
        None,
    )?;
    let wrong = Authenticator::new(KeyId::parse("key")?, vec![7; 32])?;
    assert_eq!(wrong.verify(&e), Err(Error::Authentication));
    assert!(a.verify_chain(&scope()?, &[e.clone(), e]).is_err());
    Ok(())
}

#[test]
fn independent_canonical_and_hmac_vector() -> anyhow::Result<()> {
    // Independently generated using Python struct + stdlib hmac, not the Rust encoder.
    let a = signer()?;
    let request = AppendRequest::new(
        scope()?,
        RecordId::parse("record")?,
        b"exact\0bytes".to_vec(),
    )?;
    let e = Entry::from_parts(
        request,
        [0; 32],
        Sequence::new(0),
        AuthenticationTag::from_bytes(&[0; 32])?,
        AuthenticationTag::from_bytes(&[
            139, 104, 253, 224, 247, 66, 115, 237, 63, 251, 185, 136, 191, 169, 110, 162, 200, 253,
            177, 34, 121, 125, 194, 28, 97, 211, 67, 144, 139, 126, 162, 168,
        ])?,
        EncodingVersion::V2,
        KeyId::parse("key")?,
    );
    a.verify(&e)?;
    let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(&Authenticator::canonical_bytes(&e)?),
        "7273732e6c65646765722e656e7472790000021000000000004000800000000000000100000005636861696e0000000000000000000000036b657993fc3533965230bdd7f6e59de9fcf968303f75ba0f351f007706c3203480e776"
    );
    assert_eq!(
        hex(&e.body_digest()),
        "93fc3533965230bdd7f6e59de9fcf968303f75ba0f351f007706c3203480e776"
    );
    let ledger = scope()?;
    let mut signer = a.appender_from_digest(&ledger, e.sequence(), e.tag(), &e.body_digest())?;
    let next = signer.append(&AppendRequest::new(
        ledger.clone(),
        RecordId::parse("next")?,
        vec![],
    )?)?;
    assert_eq!(next.previous_tag(), e.tag());
    assert!(matches!(
        a.appender_from_digest(&ledger, e.sequence(), e.tag(), &[0; 32]),
        Err(Error::Authentication)
    ));
    Ok(())
}

#[test]
fn every_authenticated_field_is_bound() -> anyhow::Result<()> {
    let a = signer()?;
    let r = AppendRequest::new(scope()?, RecordId::parse("r")?, b"payload".to_vec())?;
    let e = a.append(&r, None)?;
    let rebuild = |r: AppendRequest, s: Sequence, p: AuthenticationTag, k: KeyId| {
        Entry::from_parts(r, *e.salt(), s, p, e.tag(), EncodingVersion::V2, k)
    };
    let other_tenant = LedgerId::new(
        TenantId::parse("10000000-0000-4000-8000-000000000002")?,
        ChainId::parse("chain")?,
    );
    let requests = [
        AppendRequest::new(other_tenant, RecordId::parse("r")?, b"payload".to_vec())?,
        AppendRequest::new(
            LedgerId::new(scope()?.tenant(), ChainId::parse("other")?),
            RecordId::parse("r")?,
            b"payload".to_vec(),
        )?,
        AppendRequest::new(scope()?, RecordId::parse("other")?, b"payload".to_vec())?,
        AppendRequest::new(scope()?, RecordId::parse("r")?, b"payloaD".to_vec())?,
    ];
    for request in requests {
        assert_eq!(
            a.verify(&rebuild(
                request,
                e.sequence(),
                e.previous_tag(),
                e.key_id().clone()
            )),
            Err(Error::Authentication)
        );
    }
    assert_eq!(
        a.verify(&rebuild(
            r.clone(),
            Sequence::new(1),
            e.previous_tag(),
            e.key_id().clone()
        )),
        Err(Error::Authentication)
    );
    assert_eq!(
        a.verify(&rebuild(
            r.clone(),
            e.sequence(),
            AuthenticationTag::from_bytes(&[1; 32])?,
            e.key_id().clone()
        )),
        Err(Error::Authentication)
    );
    assert_eq!(
        a.verify(&rebuild(
            r.clone(),
            e.sequence(),
            e.previous_tag(),
            KeyId::parse("other")?
        )),
        Err(Error::UnsupportedKey)
    );
    let altered_tag = Entry::from_parts(
        r,
        *e.salt(),
        e.sequence(),
        e.previous_tag(),
        AuthenticationTag::from_bytes(&[1; 32])?,
        EncodingVersion::V2,
        e.key_id().clone(),
    );
    assert_eq!(a.verify(&altered_tag), Err(Error::Authentication));
    for size in [0, 1, 31, 33, 64] {
        assert!(AuthenticationTag::from_bytes(&vec![0; size]).is_err());
    }
    assert!(!format!("{a:?} {e:?}").contains("payload"));
    assert!(!format!("{e:?}").contains(&format!("{:?}", e.salt())));
    assert!(
        AppendRequest::new(
            scope()?,
            RecordId::parse("r")?,
            vec![0; MAX_PAYLOAD_BYTES + 1]
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn length_prefixes_and_window_anchor_are_unambiguous() -> anyhow::Result<()> {
    let a = signer()?;
    let make = |chain: &str, id: &str| -> anyhow::Result<Entry> {
        Ok(a.append(
            &AppendRequest::new(
                LedgerId::new(scope()?.tenant(), ChainId::parse(chain)?),
                RecordId::parse(id)?,
                vec![],
            )?,
            None,
        )?)
    };
    assert_ne!(
        Authenticator::canonical_bytes(&make("a", "bc")?)?,
        Authenticator::canonical_bytes(&make("ab", "c")?)?
    );
    let first = make("chain", "first")?;
    let second = a.append(
        &AppendRequest::new(scope()?, RecordId::parse("second")?, vec![])?,
        Some(&first),
    )?;
    let third = a.append(
        &AppendRequest::new(scope()?, RecordId::parse("third")?, vec![])?,
        Some(&second),
    )?;
    assert!(matches!(
        a.verify_window(&scope()?, Some(&first), vec![third]),
        Err(Error::SequenceGap)
    ));
    assert!(
        a.verify_window(&scope()?, Some(&make("other", "r")?), vec![])
            .is_err()
    );
    assert_eq!(
        a.verify_window(&scope()?, Some(&second), vec![])?
            .verification()
            .count(),
        0
    );
    let max = Entry::from_parts(
        AppendRequest::new(scope()?, RecordId::parse("max")?, vec![])?,
        *first.salt(),
        Sequence::new(u64::MAX),
        first.previous_tag(),
        first.tag(),
        EncodingVersion::V2,
        KeyId::parse("key")?,
    );
    assert!(matches!(
        a.verify_window(&scope()?, Some(&max), vec![]),
        Err(Error::Authentication)
    ));
    Ok(())
}

#[test]
fn encoded_read_charge_matches_canonical_bytes() -> anyhow::Result<()> {
    let a = Authenticator::new(KeyId::parse("密钥")?, vec![7; 32])?;
    let ledger = LedgerId::new(scope()?.tenant(), ChainId::parse("链")?);
    for size in [0, 1, MAX_PAYLOAD_BYTES] {
        let entry = a.append(
            &AppendRequest::new(
                ledger.clone(),
                RecordId::parse(&"é".repeat(257))?,
                vec![9; size],
            )?,
            None,
        )?;
        assert_eq!(entry.encoded_len(), 159 + 3 + 514 + 6 + size);
        assert_eq!(
            Authenticator::canonical_bytes(&entry)?.len(),
            Authenticator::canonical_bytes(&a.append(
                &AppendRequest::new(ledger.clone(), RecordId::parse("r")?, vec![])?,
                None
            )?)?
            .len()
        );
        a.verify(&entry)?;
    }
    Ok(())
}

#[test]
fn request_constructor_infers_collected_payload() -> anyhow::Result<()> {
    let request = AppendRequest::new(scope()?, RecordId::parse("collected")?, (0..3u8).collect())?;
    assert_eq!(request.payload(), &[0, 1, 2]);
    Ok(())
}
