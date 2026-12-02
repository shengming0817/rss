use crate::db::*;
use anyhow::Result;
use std::time::Duration;

#[tokio::test]
async fn partition_allocator_hands_off_after_original_transaction() -> Result<()> {
    run(
        Encoding::Utf8,
        partition_allocator_hands_off_after_original_transaction_on,
    )
    .await
}

async fn partition_allocator_hands_off_after_original_transaction_on(db: &Db) -> Result<()> {
    for commit in [false, true] {
        let key = if commit { "commit" } else { "rollback" };
        let first_id = format!("first-{key}");
        let second_id = format!("second-{key}");
        let mut first = db.writer.begin().await?;
        prepare(&mut first, "orders", key).await?;
        assert_eq!(
            append(
                &mut first,
                &message(&first_id, TENANT, Some(key))?.canonical_bytes(),
                None
            )
            .await?,
            "inserted"
        );
        let mut next = db.writer.begin().await?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *next)
            .await?;
        let waiting = async {
            prepare(&mut next, "orders", key).await?;
            assert_eq!(
                append(
                    &mut next,
                    &message(&second_id, TENANT, Some(key))?.canonical_bytes(),
                    None
                )
                .await?,
                "inserted"
            );
            next.commit().await?;
            Ok::<_, anyhow::Error>(())
        };
        let release = async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !sqlx::query_scalar::<_, bool>("SELECT cardinality(pg_blocking_pids($1))>0")
                    .bind(pid)
                    .fetch_one(&db.owner)
                    .await?
                {
                    tokio::task::yield_now().await;
                }
                Ok::<_, sqlx::Error>(())
            })
            .await??;
            if commit {
                first.commit().await?;
            } else {
                first.rollback().await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(waiting, release)?;
        let rows:Vec<(String,bool)>=sqlx::query_as("SELECT message_id,partition_head FROM rss_transactional_messaging.outbox WHERE partition_key=$1 ORDER BY partition_seq").bind(key).fetch_all(&db.writer).await?;
        if commit {
            assert_eq!(rows, [(first_id, true), (second_id, false)]);
        } else {
            assert_eq!(rows, [(second_id, true)]);
        }
    }
    Ok(())
}
