use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
mod examples;
#[path = "../../fixtures/message_fence.rs"]
mod fence_fixture;
mod writer;

async fn prepare(fixture: &testkit::PgTlsFixture) -> anyhow::Result<sqlx::PgPool> {
    let fixture = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "tmsg-pg",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let params = fixture.params();
    let owner = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(
            PgConnectOptions::new()
                .host(&params.host)
                .port(params.port)
                .database(&params.database)
                .username(&params.username)
                .options([
                    ("rss.tenant_id", "f47ac10b-58cc-4372-a567-0e02b2c3d479"),
                    ("rss.storage_target", "01010101010101010101010101010101"),
                    ("rss.storage_lineage", "02020202020202020202020202020202"),
                    ("rss.execution_epoch", "1"),
                ])
                .password(&params.password)
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert_from_pem(fixture.ca_pem().as_bytes().to_vec()),
        )
        .await?;
    sqlx::raw_sql("CREATE ROLE rss_tmsg_relay NOLOGIN NOBYPASSRLS; CREATE ROLE tmsg_runtime LOGIN PASSWORD 'fixture-only' NOBYPASSRLS;")
            .execute(&owner).await?;
    sqlx::raw_sql(rss_transactional_messaging_postgres::MIGRATION_SQL)
        .execute(&owner)
        .await?;
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_transactional_messaging TO tmsg_runtime; GRANT SELECT ON rss_transactional_messaging.policy TO tmsg_runtime;  GRANT SELECT ON rss_transactional_messaging.outbox TO tmsg_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.prepare_outbox_partitions(jsonb),rss_transactional_messaging.append_outbox(bytea,jsonb) TO tmsg_runtime; ").execute(&owner).await?;
    sqlx::raw_sql("CREATE TABLE public.business_effects (tenant_id uuid NOT NULL, id text NOT NULL, PRIMARY KEY(tenant_id,id)); ALTER TABLE public.business_effects ENABLE ROW LEVEL SECURITY; ALTER TABLE public.business_effects FORCE ROW LEVEL SECURITY; CREATE POLICY tenant_effect ON public.business_effects USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid); GRANT SELECT,INSERT ON public.business_effects TO tmsg_runtime;").execute(&owner).await?;
    fence_fixture::provision(&owner).await?;
    Ok(owner)
}

#[tokio::test]
async fn provider_consumer() -> anyhow::Result<()> {
    let network = testkit::bridge_network("provider-consumer").await?;
    let fixture = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "provider-consumer",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let owner = prepare(&fixture).await?;
    sqlx::raw_sql("GRANT SELECT,INSERT,UPDATE,DELETE ON rss_transactional_messaging.inbox TO tmsg_runtime; GRANT EXECUTE ON FUNCTION rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint),rss_transactional_messaging.next_outbox_wakeup(uuid,text),rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid),rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text) TO tmsg_runtime;").execute(&owner).await?;
    examples::run(&fixture, &network, &owner).await?;
    owner.close().await;
    Ok(())
}

#[tokio::test]
async fn writer_consumer() -> anyhow::Result<()> {
    let network = testkit::bridge_network("writer-consumer").await?;
    let fixture = testkit::postgres_tls(
        testkit::NetworkAttachment {
            network: network.name(),
            dns_name: "writer-consumer",
        },
        testkit::PgTlsServerIdentity::MatchingHost,
    )
    .await?;
    let owner = prepare(&fixture).await?;
    writer::run(&fixture).await?;
    owner.close().await;
    Ok(())
}
