/* rss-ci
[[risk_group]]
id = "device-command-postgres.consumer"
owner_package = "rss-device-command-postgres"
owns_containers = true
*/
mod examples;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
use sqlx::PgPool;
async fn setup(fixture: &testkit::PgTlsFixture) -> anyhow::Result<PgPool> {
    let p = fixture.params();
    let owner = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(
            PgConnectOptions::new()
                .host(&p.host)
                .port(p.port)
                .database(&p.database)
                .username(&p.username)
                .options([
                    ("rss.tenant_id", "f47ac10b-58cc-4372-a567-0e02b2c3d479"),
                    ("rss.storage_target", "01010101010101010101010101010101"),
                    ("rss.storage_lineage", "02020202020202020202020202020202"),
                    ("rss.execution_epoch", "1"),
                ])
                .password(&p.password)
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert_from_pem(fixture.ca_pem().as_bytes().to_vec()),
        )
        .await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; CREATE ROLE device_owner NOLOGIN NOBYPASSRLS; CREATE ROLE device_runtime LOGIN PASSWORD 'fixture-only' NOBYPASSRLS; DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO device_owner',current_database()); END $$;").execute(&owner).await?;
    sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
        .execute(&owner)
        .await?;
    let mut install = owner.begin().await?;
    sqlx::raw_sql("SET LOCAL ROLE device_owner")
        .execute(&mut *install)
        .await?;
    sqlx::raw_sql(rss_device_command_postgres::MIGRATION_SQL)
        .execute(&mut *install)
        .await?;
    install.commit().await?;
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging,rss_device_command TO device_runtime; GRANT SELECT ON rss_transactional_messaging.policy TO device_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON rss_transactional_messaging.inbox TO device_runtime; GRANT SELECT ON rss_transactional_messaging.outbox TO device_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.check_execution(),rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO device_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint),rss_transactional_messaging.next_outbox_wakeup(uuid,text),rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid),rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO device_runtime; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_device_command TO device_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA rss_device_command TO device_runtime;").execute(&owner).await?;
    fence_fixture::provision(&owner).await?;
    Ok(owner)
}
