#!/usr/bin/env python3
"""Compare two production revisions using the same Device Command PG measurement harness."""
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
PACKAGE = "tests/device-command-postgres-integration"
SHARED = [f"tests/fixtures/{name}.rs" for name in ("message_fence", "pg_barrier", "pg_clock")]
ENTRY = "authority_cost::takeover_under_fixed_load"


def revision(ref):
    return subprocess.check_output(
        ["/usr/bin/git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
        cwd=ROOT, text=True).strip()


def extract(sha, dest, paths=()):
    dest.mkdir(exist_ok=True)
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["/usr/bin/git", "archive", sha, *paths], cwd=ROOT, stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            source.extractall(dest, filter="data")


def external_pins(tree):
    with (tree / "Cargo.lock").open("rb") as lock:
        return {(p["name"], p["version"], p["source"], p.get("checksum"))
                for p in tomllib.load(lock)["package"] if "source" in p}


def measure(tree, sha, harness, recipe, env, log):
    extract(sha, tree)
    pins = external_pins(tree)
    shutil.rmtree(tree / PACKAGE, ignore_errors=True)
    extract(harness, tree, [PACKAGE, *SHARED])
    subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"],
                   cwd=tree, env=env, stdout=subprocess.DEVNULL, check=True)
    if external_pins(tree) != pins:
        raise ValueError(f"harness overlay changed external dependency pins at {sha}")
    with log.open("x") as stream:
        subprocess.run(["cargo", "run", "--locked", "-p", "testkit", "--features", "containers",
                        "--bin", "rss-test-launcher", "--", "--", "cargo", "test", "--locked",
                        "-p", "device-command-postgres-integration", "--test", "suite", ENTRY,
                        "--", "--exact", "--ignored", "--nocapture"], cwd=tree,
                       env=env | {"CI_MEASUREMENT": json.dumps(recipe),
                                  "RSS_TEST_RUN_ID": "rss-compare-" + uuid.uuid4().hex},
                       stdout=stream, stderr=subprocess.STDOUT, check=True)
    lines = log.read_text().splitlines()
    if not any(f"test {ENTRY} ... ok" in line for line in lines):
        raise ValueError(f"missing successful measurement test in {log}")
    rows = [json.loads(line) for line in lines if line.startswith('{"active":')]
    expected = [(n, contended) for n in recipe["load"]["active"] for contended in (False, True)]
    if ([(r["active"], r["contended"]) for r in rows] != expected
            or any(r["parameters"] != recipe or r["measurement"] != "authority-cost" for r in rows)):
        raise ValueError(f"incomplete or mismatched samples in {log}")
    return {"revision": sha, "harness": harness, "samples": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    recipe = json.loads(os.environ["CI_MEASUREMENT"])
    recipe["baseline"] = revision(recipe["baseline"])
    candidate = revision(args.candidate)
    if candidate == recipe["baseline"]:
        raise ValueError("choose distinct baseline and candidate revisions")
    # A unique directory keeps both logs available even if the second execution fails.
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="rss-authority-comparison-") as tmp:
        env = os.environ.copy()
        env.pop("CI_ARTIFACTS", None)
        env.setdefault("CARGO_TARGET_DIR", str(Path(tmp) / "target"))
        result = {}
        for side, sha in (("baseline", recipe["baseline"]), ("candidate", candidate)):
            result[side] = measure(Path(tmp) / side, sha, candidate, recipe, env, output / (side + ".log"))
            (output / (side + ".json")).write_text(json.dumps(result[side], indent=2) + "\n")
    print(output)


if __name__ == "__main__":
    main()
