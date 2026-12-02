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
        for table in ["raw", "summaries"] {
            f.ch.sql(&format!(
                "CREATE ROW POLICY overbroad ON rss_ts_ch.{table} USING 1 TO ch_reader"
            ))
            .await?;
            let wrong = bind(owner, TENANT, "ch_reader").await;
            assert!(
                wrong.is_err_and(|e| e.downcast_ref::<Error>() == Some(&Error::Unauthorized)),
                "accepted broader {table} policy"
            );
            f.ch.sql(&format!("DROP ROW POLICY overbroad ON rss_ts_ch.{table}"))
                .await?;
        }
        bind(owner, TENANT, "ch_reader").await?;
        Ok(())
    })
    .await
}
