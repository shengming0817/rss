use super::*;
#[tokio::test]
async fn each_binding_checks_the_real_reader_and_both_table_policies() -> anyhow::Result<()> {
    prove("ch-permissions", async |f| {
        let owner = &f.store.owner;
        assert!(
            bind(owner, TENANT, "ch_other")
                .await
                .is_err_and(|e| e.downcast_ref::<Error>() == Some(&Error::Unauthorized))
        );
        f.ch.sql("CREATE ROW POLICY overbroad ON rss_ts_ch.summaries USING 1 TO ch_reader")
            .await?;
        let wrong = bind(owner, TENANT, "ch_reader").await;
        assert!(wrong.is_err_and(|e| e.downcast_ref::<Error>() == Some(&Error::Unauthorized)));
        f.ch.sql("DROP ROW POLICY overbroad ON rss_ts_ch.summaries")
            .await?;
        bind(owner, TENANT, "ch_reader").await?;
        Ok(())
    })
    .await
}
