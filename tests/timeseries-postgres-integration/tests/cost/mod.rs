use super::*;

// Read the root's inclusive buffer count. It includes the SQL executed inside
// the actual component function; planning/catalog reads are reported separately.
fn blocks(json: &serde_json::Value) -> anyhow::Result<i64> {
    let root = &json[0]["Plan"];
    let count = |name: &str| {
        root[name]
            .as_i64()
            .ok_or_else(|| anyhow::anyhow!("missing {name}"))
    };
    Ok(count("Shared Hit Blocks")? + count("Shared Read Blocks")?)
}
mod density;
mod expiry;
mod invalidation;
