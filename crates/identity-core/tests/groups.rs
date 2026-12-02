use rss_identity_core::groups::UpstreamGroups;

#[test]
#[allow(clippy::unwrap_used, reason = "test fixture")]
fn group_values_are_exact_bounded_sets_and_missing_is_not_empty() {
    let groups = UpstreamGroups::present(vec![
        "/team/child".into(),
        " group ".into(),
        "/team/child".into(),
    ])
    .unwrap();
    assert_eq!(
        groups.values(),
        Some([" group ".to_string(), "/team/child".to_string()].as_slice())
    );
    assert_eq!(UpstreamGroups::NotConfigured.values(), None);
    assert_eq!(UpstreamGroups::Missing.values(), None);
    assert_eq!(
        UpstreamGroups::present(vec![]).unwrap().values(),
        Some([].as_slice())
    );
    for values in [
        vec!["".into()],
        vec!["\n".into()],
        vec!["x".repeat(257)],
        vec!["x".into(); 1025],
    ] {
        assert!(UpstreamGroups::present(values).is_err());
    }
    assert!(
        UpstreamGroups::present(
            (0..1024)
                .map(|i| format!("{i:04}{}", "x".repeat(252)))
                .collect()
        )
        .is_ok()
    );
}
