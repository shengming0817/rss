use anyhow::{Context, ensure};
use serde_json::Value;
/// Count scanned tuples, including rejected candidates and repeated inner scans.
/// Also check buffers: rows returned by an index-only access can hide excess work.
pub fn bounded(plan: &Value, table: &str, window: u64) -> anyhow::Result<()> {
    fn visit(node: &Value, table: &str, found: &mut bool) -> anyhow::Result<u64> {
        let mut total = 0;
        if node["Relation Name"] == table {
            *found = true;
            let loops = node["Actual Loops"]
                .as_u64()
                .context("missing actual loops")?;
            let rows = node["Actual Rows"]
                .as_u64()
                .context("missing actual rows")?;
            total = (rows
                + node["Rows Removed by Filter"].as_u64().unwrap_or(0)
                + node["Rows Removed by Index Recheck"].as_u64().unwrap_or(0))
                * loops;
        }
        if let Some(children) = node["Plans"].as_array() {
            for child in children {
                total += visit(child, table, found)?;
            }
        }
        Ok(total)
    }
    let mut found = false;
    let work = visit(plan, table, &mut found)?;
    ensure!(found, "missing measured access to {table}: {plan}");
    let blocks = plan["Shared Hit Blocks"]
        .as_u64()
        .context("missing buffer evidence")?
        + plan["Shared Read Blocks"]
            .as_u64()
            .context("missing buffer evidence")?;
    ensure!(
        work <= 4 * (window + 1) && blocks <= 32 * (window + 1),
        "unbounded {table} access for window {window}: {work} tuples, {blocks} blocks; {plan}"
    );
    Ok(())
}
