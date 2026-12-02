use crate::fixture::{self, Fixture};
use anyhow::{Context, Result};
use rss_transactional_messaging_recovery::OperationId;
use serde_json::{Value, json};
use sqlx::{Acquire, PgConnection, PgPool};

struct Job {
    operation: String,
    dead_letter: String,
}
const DIGEST: &[u8] = &[9; 32];

impl Job {
    async fn claim(&self, conn: &mut PgConnection) -> Result<Value> {
        Ok(sqlx::query_scalar(
            "SELECT rss_transactional_messaging.archive_claim($1::uuid,$2::uuid,1,$3,172800,604800,false,60000,4)",
        )
        .bind(&self.operation).bind(&self.dead_letter).bind(DIGEST)
        .fetch_one(conn).await?)
    }

    async fn state(&self, admin: &PgPool) -> Result<(Vec<u8>, bool, bool)> {
        Ok(sqlx::query_as(
            "SELECT d.capsule,j.purged,o.verified FROM rss_transactional_messaging.archive_jobs j
             JOIN rss_transactional_messaging.archive_objects o USING (tenant_id,operation_id,generation)
             JOIN rss_transactional_messaging.consumer_dead_letter d ON (d.tenant_id,d.id)=(j.tenant_id,j.dead_letter_id)
             WHERE j.tenant_id=$1::uuid AND j.operation_id=$2::uuid",
        ).bind(fixture::TENANT).bind(&self.operation).fetch_one(admin).await?)
    }

    async fn purge(
        &self,
        conn: &mut PgConnection,
        token: &str,
        object: &Value,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT rss_transactional_messaging.archive_purge($1::uuid,$2::uuid,$3,$4)")
            .bind(&self.operation)
            .bind(token)
            .bind(DIGEST)
            .bind(object)
            .execute(conn)
            .await?;
        Ok(())
    }

    async fn prepare(&self, conn: &mut PgConnection, first: &Value) -> Result<Value> {
        let generation = first["job"]["generation"]
            .as_str()
            .context("claim generation")?;
        let horizon = first["now"].as_i64().context("database time")?
            + first["receipt"]
                .as_i64()
                .context("receipt floor")?
                .max(604800)
            + 600;
        let bytes = b"PG repository evidence";
        let object = json!({
            "key": format!("consumer/{}/{}/{generation}.v1.enc", fixture::TENANT, self.dead_letter),
            "length": bytes.len(), "checksum": ring::digest::digest(&ring::digest::SHA256,bytes).as_ref(),
            "retainUntil": horizon, "version": null,
        });
        sqlx::query(
            "SELECT rss_transactional_messaging.archive_prepare($1::uuid,$2::uuid,$3,$4,$5)",
        )
        .bind(&self.operation)
        .bind(token(first)?)
        .bind(DIGEST)
        .bind(&object)
        .bind(bytes.as_slice())
        .execute(conn)
        .await?;
        Ok(object)
    }

    async fn record(&self, conn: &mut PgConnection, claim: &Value, object: &Value) -> Result<()> {
        sqlx::query(
            "SELECT rss_transactional_messaging.archive_record($1::uuid,$2::uuid,$3,$4::uuid,$5)",
        )
        .bind(&self.operation)
        .bind(token(claim)?)
        .bind(DIGEST)
        .bind(
            claim["job"]["generation"]
                .as_str()
                .context("claim generation")?,
        )
        .bind(object)
        .execute(conn)
        .await?;
        Ok(())
    }
}

fn token(claim: &Value) -> Result<&str> {
    claim["job"]["lease_token"].as_str().context("claim token")
}

fn rejected(result: Result<(), sqlx::Error>, expected: &str) -> Result<()> {
    let failure = result.err().context("unsafe HOT purge succeeded")?;
    anyhow::ensure!(
        failure
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref()
            == Some(expected),
        "expected {expected}, got {failure}"
    );
    Ok(())
}

async fn set_binding(conn: &mut PgConnection, epoch: i64, lineage: &str) -> Result<()> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,false), set_config('rss.execution_epoch',$2,false),
                         set_config('rss.storage_target',repeat('01',16),false), set_config('rss.storage_lineage',repeat($3,16),false)")
        .bind(fixture::TENANT).bind(epoch.to_string()).bind(lineage).execute(conn).await?;
    Ok(())
}

async fn restored_proof(
    f: &Fixture,
    job: &Job,
    conn: &mut PgConnection,
    object: &Value,
) -> Result<()> {
    // Keep the recorded proof fixed. Reclaim under a valid current binding in each restored database.
    let before = job.state(&f.admin).await?;
    for (epoch, lineage) in [(2_i64, "02"), (1, "03")] {
        let mut restored = conn.begin().await?;
        set_binding(&mut restored, epoch, lineage).await?;
        sqlx::query(
            "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=$1 WHERE tenant_id=$2::uuid",
        )
        .bind(epoch)
        .bind(fixture::TENANT)
        .execute(&f.admin)
        .await?;
        sqlx::query("UPDATE rss_transactional_messaging.storage_lineage SET lineage=decode(repeat($1,16),'hex')")
            .bind(lineage).execute(&f.admin).await?;
        let claim = job.claim(&mut restored).await?;
        rejected(
            job.purge(&mut restored, token(&claim)?, object).await,
            "PZ003",
        )?;
        restored.rollback().await?;
        assert_eq!(job.state(&f.admin).await?, before);
    }
    Ok(())
}

#[tokio::test]
async fn recorded_version_must_still_cover_policy_at_purge() -> Result<()> {
    fixture::run(async |f| {
        let role = f.typed("archive_worker")?;
        let worker = role.pg.pool().await?;
        let mut conn = worker.acquire().await?;
        set_binding(&mut conn, 1, "02").await?;
        let job = Job { operation: OperationId::new().to_string(), dead_letter: role.dead_letter };
        let first = job.claim(&mut conn).await?;
        let lease = token(&first)?;
        let mut object = job.prepare(&mut conn, &first).await?;
        let pending = job.state(&f.admin).await?;
        assert!(!pending.0.is_empty() && !pending.1 && !pending.2);
        rejected(job.purge(&mut conn, lease, &object).await, "23514")?;
        assert_eq!(job.state(&f.admin).await?, pending);

        object["version"] = json!("recorded-version");
        job.record(&mut conn, &first, &object).await?;
        let before = (pending.0, false, true);
        let mut different = object.clone();
        different["version"] = json!("unrecorded-version");
        rejected(job.purge(&mut conn, lease, &different).await, "23514")?;
        assert_eq!(job.state(&f.admin).await?, before);

        let mut control = conn.begin().await?;
        job.purge(&mut control, lease, &object).await?;
        control.rollback().await?;
        restored_proof(f, &job, &mut conn, &object).await?;
        sqlx::query("UPDATE rss_transactional_messaging.storage_lineage SET lineage=decode(repeat('02',16),'hex')")
            .execute(&f.admin).await?;
        sqlx::query("UPDATE rss_transactional_messaging.policy SET receipt_retention_seconds=receipt_retention_seconds+31536000")
            .execute(&f.admin).await?;
        rejected(job.purge(&mut conn, lease, &object).await, "22023")?;
        assert_eq!(job.state(&f.admin).await?, before);
        drop(conn);
        worker.close().await;
        Ok(())
    }).await
}
