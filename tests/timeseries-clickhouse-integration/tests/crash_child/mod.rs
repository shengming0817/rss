use super::*;
#[derive(serde::Deserialize)]
struct Material {
    host: String,
    port: u16,
    database: String,
    pg_ca: String,
    endpoint: String,
    ca: String,
}
#[tokio::test]
#[ignore = "only the crash parent supplies the fixture and terminates this process"]
async fn write() -> anyhow::Result<()> {
    use std::io::Read;
    let m: Material = serde_json::from_reader(std::io::stdin().take(65536))?;
    let options = PgConnectOptions::new()
        .host(&m.host)
        .port(m.port)
        .database(&m.database)
        .username("ch_runtime")
        .password("fixture-only")
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(m.pg_ca.into_bytes());
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await?;
    let writer = open(&m.endpoint, &m.ca, pool, limits()?).await?;
    let outcome = super::write(
        &writer,
        stream_batch(&definition(TENANT)?, "source", "crash", 1)?,
    )
    .await?;
    anyhow::bail!("write finished before process termination: {outcome:?}")
}
