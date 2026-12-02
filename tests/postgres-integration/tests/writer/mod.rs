use std::time::Duration;
pub(super) async fn run(fixture: &testkit::PgTlsFixture) -> anyhow::Result<()> {
    let params = fixture.params();
    let binaries: Vec<String> = match std::env::var("RSS_OUTBOX_WRITER_CONSUMERS") {
        Ok(value) => {
            let values: Vec<String> = serde_json::from_str(&value)?;
            anyhow::ensure!(!values.is_empty(), "empty writer selection");
            values
        }
        Err(std::env::VarError::NotPresent) => vec![String::new()],
        Err(error) => return Err(error.into()),
    };
    for (index, binary) in binaries.iter().enumerate() {
        let input = serde_json::json!({
            "host":params.host,"port":params.port,"database":params.database,
            "username":"tmsg_runtime","password":"fixture-only","pg_ca":fixture.ca_pem(),
            "tenant":"f47ac10b-58cc-4372-a567-0e02b2c3d479",
            "target":([1;16]),"lineage":([2;16]),"epoch":1,"id":format!("external-writer-{index}"),
        });
        if binary.is_empty() {
            rss_examples::outbox_writer::run(serde_json::from_value(input)?).await?;
        } else {
            testkit::example_process::run_binary(binary, &input, Duration::from_secs(60)).await?;
            eprintln!("external-provider-consumer PASS {binary}");
        }
    }
    Ok(())
}
