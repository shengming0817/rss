//! Independent public consumer; fixture secrets arrive only over stdin.
use std::io::Read as _;

mod scenario;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= 65536, "fixture input exceeds budget");
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        scenario::run(serde_json::from_slice(&bytes)?),
    )
    .await??;
    Ok(())
}
