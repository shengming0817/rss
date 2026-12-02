#!/usr/bin/env python3
"""Run the same Projection measurement against two committed PG library revisions.

Set CI_MEASUREMENT to {"baseline":"<git ref>","load":{"events":32,"page":8},
"configuration":{"pg_version_num":170006,"pool_connections":4}}.
Then run python3 tests/projection-postgres-integration/compare_settlement.py --output report.json.
"""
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
PACKAGE = "tests/projection-postgres-integration"
FIXTURES = ["tests/fixtures/pg_roles.rs", "tests/fixtures/pg_barrier.rs"]
TEST = "cost::comparison::compare_single_and_batched_settlement"


def revision(ref):
    return subprocess.check_output(
        ["/usr/bin/git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
        cwd=ROOT, text=True).strip()


def extract(sha, destination, *paths):
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["/usr/bin/git", "archive", sha, "--", *paths], cwd=ROOT,
                       check=True, stdout=archive)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            source.extractall(destination, filter="data")


def external_pins(workspace):
    packages = tomllib.loads((workspace / "Cargo.lock").read_text())["package"]
    return {(p["name"], p["version"], p["source"], p.get("checksum")) for p in packages if "source" in p}


def measure(workspace, library, harness, config, log):
    extract(library, workspace)
    shutil.rmtree(workspace / PACKAGE)
    extract(harness, workspace, PACKAGE, *FIXTURES)
    pins = external_pins(workspace)
    env = os.environ | {"CI_MEASUREMENT": json.dumps(config), "RSS_TEST_RUN_ID": "projection-" + uuid.uuid4().hex}
    subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=workspace,
                   env=env, check=True, stdout=subprocess.DEVNULL)
    if external_pins(workspace) != pins:
        raise ValueError("measurement harness changed the external dependency pins")
    with log.open("w") as stream:
        subprocess.run(["cargo", "run", "--locked", "-p", "testkit", "--features", "containers",
                        "--bin", "rss-test-launcher", "--", "--", "cargo", "test", "--locked",
                        "-p", "projection-postgres-integration", "--test", "pg", TEST, "--",
                        "--exact", "--ignored", "--nocapture"], cwd=workspace, env=env, check=True,
                       stdout=stream, stderr=subprocess.STDOUT)
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"completed":')]
    if ([r["mode"] for r in rows] != ["single", "batch"]
            or any(r["parameters"] != config or r["completed"] != config["load"]["events"] for r in rows)):
        raise ValueError(f"missing comparable single/batch observations: {log}")
    return {"library_revision": library, "harness_revision": harness, "results": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    config = json.loads(os.environ["CI_MEASUREMENT"])
    baseline, candidate = revision(config["baseline"]), revision(args.candidate)
    if baseline == candidate:
        raise ValueError("baseline and candidate must be distinct revisions")
    config["baseline"] = baseline
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    result = {}
    for side, sha in [("baseline", baseline), ("candidate", candidate)]:
        with tempfile.TemporaryDirectory(prefix="projection-compare-") as tmp:
            result[side] = measure(Path(tmp), sha, candidate, config, output.with_suffix("." + side + ".log"))
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)


if __name__ == "__main__":
    main()
