use crate::db::*;
use anyhow::{Context, Result};
use std::time::Duration;

#[tokio::test]
async fn partition_allocator_hands_off_after_original_transaction() -> Result<()> {
    run(Encoding::Utf8, scenario).await
}

async fn scenario(db: &Db) -> Result<()> {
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

#[tokio::test]
async fn declarations_are_sorted_complete_and_transaction_local() -> Result<()> {
    run(Encoding::Utf8, declaration).await
}
const DECLARE: &str = "SELECT rss_transactional_messaging.prepare_outbox_partitions($1)";
async fn declaration(db: &Db) -> Result<()> {
    for key in ["a", "b"] {
        seed(db, key, Some(key), binding(1)?).await?;
    }
    let mut first = db.owner.begin().await?;
    sqlx::query("SELECT 1 FROM rss_transactional_messaging.outbox_partitions WHERE partition_key='a' FOR UPDATE").fetch_one(&mut *first).await?;
    let mut second = db.writer.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *second)
        .await?;
    let reverse = async {
        sqlx::query(DECLARE)
            .bind(serde_json::json!([["orders", "b"], ["orders", "a"]]))
            .execute(&mut *second)
            .await?;
        second.commit().await?;
        anyhow::Ok(())
    };
    let forward = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !sqlx::query_scalar::<_, bool>("SELECT cardinality(pg_blocking_pids($1))>0")
                .bind(pid)
                .fetch_one(&db.owner)
                .await?
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            anyhow::Ok(())
        })
        .await??;
        // A reverse-order implementation would already hold b while waiting on a.
        sqlx::query("SELECT 1 FROM rss_transactional_messaging.outbox_partitions WHERE partition_key='b' FOR UPDATE NOWAIT").fetch_one(&mut *first).await?;
        sqlx::query(DECLARE)
            .bind(serde_json::json!([["orders", "a"], ["orders", "b"]]))
            .execute(&mut *first)
            .await?;
        first.commit().await?;
        anyhow::Ok(())
    };
    tokio::try_join!(reverse, forward)?;
    reject_invalid_declarations(db).await
}

async fn reject_invalid_declarations(db: &Db) -> Result<()> {
    let bytes = message("outside", TENANT, Some("b"))?.canonical_bytes();
    for label in ["undeclared", "extended", "reused"] {
        let mut tx = db.writer.begin().await?;
        let result = match label {
            "extended" => {
                prepare(&mut tx, "orders", "a").await?;
                sqlx::query(DECLARE)
                    .bind(serde_json::json!([["orders", "a"], ["orders", "b"]]))
                    .execute(&mut *tx)
                    .await
                    .map(|_| ())
            }
            "reused" => {
                prepare(&mut tx, "orders", "b").await?;
                tx.rollback().await?;
                tx = db.writer.begin().await?;
                append(&mut tx, &bytes, None).await.map(|_| ())
            }
            _ => {
                prepare(&mut tx, "orders", "a").await?;
                append(&mut tx, &bytes, None).await.map(|_| ())
            }
        };
        let err = result.err().context("invalid declaration accepted")?;
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("PZ002"),
            "{label}"
        );
        tx.rollback().await?;
    }
    Ok(())
}
