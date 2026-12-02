use super::*;

#[tokio::test]
async fn pruning_during_a_history_page_preserves_its_original_snapshot() -> anyhow::Result<()> {
    let f = postgres("pg-ts-snapshot").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let seed = sample(&d, "before", 5, 8)?;
    confirmed(f.write(&batch("first", vec![seed.clone()])?).await?)?;
    let q = Authorized::<Query>::verify(&authority(TENANT)?, query(&d, QueryMode::History, 4)?)?;
    // The reader establishes its snapshot when setting tenant context. Gate the
    // next statement so a real change to both visibility and raw rows commits.
    let mut prune = f.admin.begin().await?;
    sqlx::query("LOCK TABLE rss_timeseries.fences IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *prune)
        .await?;
    let change = async {
        f.pid_waiting("relation", "SELECT kind,selection%").await?;
        let selection = serde_json::to_string(q.request().selection())?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(TENANT)
            .execute(&mut *prune)
            .await?;
        sqlx::query("SELECT rss_timeseries.put_fence($1::text::uuid,'metrics','pruned','pruned',$2::text::jsonb,0,10,NULL,NULL)")
            .bind(TENANT).bind(&selection).execute(&mut *prune).await?;
        let removed:i32=sqlx::query_scalar("SELECT rss_timeseries.prune_rows($1::text::uuid,'metrics',$2::text::jsonb,10,0,4,NULL)")
            .bind(TENANT).bind(&selection).fetch_one(&mut *prune).await?;
        assert_eq!(removed, 1);
        prune.commit().await?;
        anyhow::Ok(())
    };
    let (old, ()) = tokio::try_join!(
        async { anyhow::Ok(f.store.query(&q, None, deadline()?).await?) },
        change
    )?;
    assert!(old.availability.excluded.is_empty());
    assert_eq!(old.rows.len(), 1);
    assert_eq!(old.rows[0].sample, seed);
    let new = f.store.query(&q, None, deadline()?).await?;
    assert!(new.rows.is_empty());
    assert!(
        matches!(new.availability.excluded.as_slice(),[r] if r.reason==UnavailableReason::Pruned)
    );
    Ok(())
}

#[tokio::test]
async fn keyset_resumes_after_ties_and_skips_visited_latest_groups() -> anyhow::Result<()> {
    let f = postgres("pg-ts-keyset").await?;
    let d = definition(TENANT)?;
    f.register(&d).await?;
    let a = sample(&d, "a", 10, 1)?;
    let b = sample(&d, "b", 10, 1)?;
    let mut input = a.input().clone();
    input.id = id("c")?;
    input.stream = Stream::new(
        input.stream.scope().clone(),
        id("zsource")?,
        id("generation")?,
    );
    let c = Sample::new(input)?;
    confirmed(f.write(&batch("ties", vec![b.clone(), a.clone()])?).await?)?;
    confirmed(f.write(&batch("stream", vec![c.clone()])?).await?)?;
    for (mode, expected) in [
        (QueryMode::History, vec![a, b.clone(), c.clone()]),
        (QueryMode::Latest, vec![b, c]),
    ] {
        let q = Authorized::<Query>::verify(&authority(TENANT)?, query(&d, mode, 1)?)?;
        let mut cursor = None;
        for (i, s) in expected.into_iter().enumerate() {
            let page = f.store.query(&q, cursor.as_ref(), deadline()?).await?;
            assert_eq!(page.rows.len(), 1);
            assert_eq!(page.rows[0].sample, s);
            cursor = page.next;
            if mode == QueryMode::Latest && i == 0 {
                confirmed(
                    f.write(&batch("later", vec![sample(&d, "new", 12, 7)?])?)
                        .await?,
                )?;
            }
        }
        assert!(cursor.is_none());
    }
    Ok(())
}
