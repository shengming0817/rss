#!/usr/bin/env python3
"""Run one pinned PG measurement harness against two committed library workspaces."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "tests/timeseries-postgres-integration"
HARNESS = [PACKAGE, *("tests/fixtures/" + f for f in (
    "pg_clock.rs", "timeseries_store.rs", "timeseries_inputs.rs", "timeseries_roles.rs", "timeseries_grants.sql"))]


def revision(ref):
    return subprocess.check_output(
        ["/usr/bin/git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
        cwd=ROOT, text=True).strip()


def extract(sha, destination, paths=()):
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["/usr/bin/git", "archive", "--format=tar", sha, "--", *paths],
                       cwd=ROOT, stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            source.extractall(destination, filter="data")


def registry_versions(workspace):
    lock = tomllib.loads((workspace / "Cargo.lock").read_text())
    return {(p["name"], p["version"], p["source"], p.get("checksum"))
            for p in lock["package"] if "source" in p}


def measure(workspace, sha, harness, config, log):
    extract(sha, workspace)
    shutil.rmtree(workspace / PACKAGE)
    extract(harness, workspace, HARNESS)
    pinned = registry_versions(workspace)
    env = os.environ | {"CI_MEASUREMENT": json.dumps(config), "RSS_TEST_RUN_ID": "ts-compare-" + uuid.uuid4().hex}
    # Only the harness dev-dependency edges can differ from the measured checkout.
    subprocess.run(["cargo", "metadata", "--format-version", "1"], cwd=workspace,
                   env=env, stdout=subprocess.DEVNULL, check=True)
    if registry_versions(workspace) != pinned:
        raise ValueError("overlay changed the measured revision's external dependency pins")
    with log.open("w") as stream:
        subprocess.run([
            "cargo", "run", "--locked", "-p", "testkit", "--features", "containers",
            "--bin", "rss-test-launcher", "--", "--", "cargo", "test", "--locked",
            "-p", "timeseries-postgres-integration", "--test", "pg_storage", "measurement::mixed_write_load",
            "--", "--exact", "--ignored", "--nocapture",
        ], cwd=workspace, env=env, stdout=stream, stderr=subprocess.STDOUT, check=True)
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"committed_samples":')]
    if len(rows) != 1 or rows[0]["measurement"] != config:
        raise ValueError(f"missing matching measurement in {log}")
    return {"library_revision": sha, "harness_revision": harness, "result": rows[0]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--harness", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    config = json.loads(os.environ["CI_MEASUREMENT"])
    baseline, candidate, harness = map(revision, (config["baseline"], args.candidate, args.harness))
    if baseline == candidate:
        raise ValueError("baseline and candidate must be distinct revisions")
    config["baseline"] = baseline
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    result = {}
    with tempfile.TemporaryDirectory(prefix="rss-timeseries-compare-") as tmp:
        for label, sha in [("baseline", baseline), ("candidate", candidate)]:
            workspace = Path(tmp) / label
            log = output.with_suffix("." + label + ".log")
            result[label] = measure(workspace, sha, harness, config, log)
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)


if __name__ == "__main__":
    main()
