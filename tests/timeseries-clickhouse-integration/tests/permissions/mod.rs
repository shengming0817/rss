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
        let other = definition(OTHER)?;
        assert!(matches!(
            f.store
                .query(&read_request(&other, 1)?, None, deadline()?)
                .await,
            Err(Error::Unauthorized)
        ));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn new_owner_rejects_installation_or_service_privilege_drift() -> anyhow::Result<()> {
    prove("ch-admission", async |f| {
        for (change, restore, expected) in [
            (
                "ALTER TABLE rss_ts_ch.batches NO FORCE ROW LEVEL SECURITY",
                "ALTER TABLE rss_ts_ch.batches FORCE ROW LEVEL SECURITY",
                Error::Invariant,
            ),
            (
                "GRANT SELECT ON rss_ts_ch.batches TO ch_guard",
                "REVOKE SELECT ON rss_ts_ch.batches FROM ch_guard",
                Error::Unauthorized,
            ),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(change))
                .execute(&f.admin)
                .await?;
            assert!(
                f.reopen()
                    .await
                    .is_err_and(|e| e.downcast_ref::<Error>() == Some(&expected))
            );
            sqlx::raw_sql(sqlx::AssertSqlSafe(restore))
                .execute(&f.admin)
                .await?;
        }
        f.ch.sql("GRANT SELECT ON rss_ts_ch.raw TO ch_writer")
            .await?;
        assert!(
            f.reopen()
                .await
                .is_err_and(|e| e.downcast_ref::<Error>() == Some(&Error::Unauthorized))
        );
        f.ch.sql("REVOKE SELECT ON rss_ts_ch.raw FROM ch_writer")
            .await?;
        f.reopen().await?;
        Ok(())
    })
    .await
}
