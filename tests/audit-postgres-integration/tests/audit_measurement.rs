/* rss-ci
[[risk_group]]
id = "audit.batch-cost"
owner_package = "rss-audit-postgres"
owns_containers = true
namespace = "batch"
role = "measurement"
no_default_features = true
features = ["ledger"]
test_inputs = ["tests/measurement/batch.rs"]

[[risk_group]]
id = "audit.write-pressure"
owner_package = "rss-audit-postgres"
owns_containers = true
namespace = "pressure"
role = "measurement"
no_default_features = true
features = ["ledger"]
test_inputs = ["tests/measurement/pressure.rs"]
*/
//! Select a namespace with CI_FILTER and pass CI_MEASUREMENT, for example
//! {"baseline":"<comparison commit SHA>","load":{"rows":8,"payload_bytes":512},
//! "configuration":{"pg_version_num":170006,"pool_connections":4,"integrity":"plain"}}.
//! Repeat with identical load/config on the comparison revision. Use NEXTEST_SUCCESS_OUTPUT=immediate
//! to retain measurement JSON in the command log. Wire bytes include PostgreSQL/TLS framing.
#[path = "measurement/batch.rs"]
mod batch;
#[path = "../../fixtures/pg_roles.rs"]
pub mod pg;
#[path = "../../fixtures/pg_clock.rs"]
pub mod pg_clock;
#[path = "measurement/pressure.rs"]
mod pressure;
pub mod support;
use anyhow::{Context, ensure};
use rss_audit_postgres::Integrity;
use serde_json::{Value, json};

struct Workload {
    parameters: Value,
    rows: usize,
    bytes: usize,
}
impl Workload {
    async fn read(db: &pg::Database) -> anyhow::Result<Self> {
        let p: Value = serde_json::from_str(&std::env::var("CI_MEASUREMENT")?)?;
        let sha = p["baseline"]
            .as_str()
            .context("baseline must be a full Git SHA")?;
        ensure!(
            sha.len() == 40 && sha.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid baseline SHA"
        );
        let rows = usize::try_from(p["load"]["rows"].as_u64().context("missing load.rows")?)?;
        let bytes = usize::try_from(
            p["load"]["payload_bytes"]
                .as_u64()
                .context("missing load.payload_bytes")?,
        )?;
        ensure!(
            (1..=1024).contains(&rows)
                && (1..rss_audit_core::MAX_RECORD_BYTES).contains(&bytes)
                && rows.saturating_mul(bytes) <= 8 << 20,
            "load exceeds fixture capacity"
        );
        let version: i32 =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
                .fetch_one(&db.admin)
                .await?;
        ensure!(
            p["configuration"]["pg_version_num"] == version
                && p["configuration"]["pool_connections"]
                    == db.writer.options().get_max_connections(),
            "requested PG or pool configuration differs from fixture"
        );
        Ok(Self {
            parameters: p,
            rows,
            bytes,
        })
    }
    fn integrity(&self) -> anyhow::Result<Integrity> {
        match self.parameters["configuration"]["integrity"].as_str() {
            Some("plain") => Ok(Integrity::Plain),
            Some("ledger") => support::integrity(),
            _ => anyhow::bail!("integrity must be plain or ledger"),
        }
    }
    fn records(&self) -> anyhow::Result<Vec<rss_audit_core::PreparedAuditV1>> {
        let records: Vec<_> = (0..self.rows)
            .map(|i| support::record(pg::TENANT, &format!("row-{i}"), &vec![b'x'; self.bytes]))
            .collect::<anyhow::Result<_>>()
            .with_context(|| {
                format!(
                    "cannot encode load of {} rows, {} payload bytes each",
                    self.rows, self.bytes
                )
            })?;
        let size = records
            .iter()
            .map(|row| row.canonical_bytes().len())
            .sum::<usize>();
        ensure!(
            support::budget()?.supports_batch(records.len(), size),
            "encoded load of {} rows and {size} canonical bytes exceeds batch capacity",
            records.len()
        );
        Ok(records)
    }
    fn report(&self, name: &str, result: Value) {
        println!(
            "{}",
            json!({"measurement":name,"parameters":self.parameters,"debug_assertions":cfg!(debug_assertions),"result":result})
        );
    }
}
