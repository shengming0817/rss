#!/usr/bin/env python3
"""Measure two committed Projection libraries with the same settlement workload.

Set CI_MEASUREMENT to {"baseline":"<git ref>","load":{"events":32,"page":8},
"configuration":{"pg_version_num":170006,"pool_connections":4}}.
Run compare_settlement.py --output report.json. To pair the baseline with a sample
from the explicit CI measurement, also pass --candidate-artifacts <CI_ARTIFACTS>.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "hack"))
from ci_evidence import batch_passed

PACKAGE = "tests/projection-postgres-integration"
FIXTURE = "tests/fixtures/pg_roles.rs"
SAMPLE = Path("results/providers/projection-settlement.json")
TYPED_EVENT_API = "a7a3c4fd4"
GIT = "/usr/bin/git"


def revision(ref):
    result = subprocess.run([GIT, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
                            cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"unknown Git commit: {ref}")
    return result.stdout.strip()


def extract(sha, destination, *paths):
    with tempfile.TemporaryFile() as archive:
        subprocess.run([GIT, "archive", sha, "--", *paths], cwd=ROOT, check=True, stdout=archive)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            source.extractall(destination, filter="data")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def external_pins(workspace):
    packages = tomllib.loads((workspace / "Cargo.lock").read_text())["package"]
    return {(p["name"], p["version"], p["source"], p.get("checksum")) for p in packages if "source" in p}


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")
    Path(stream.name).replace(path)


def check_rows(rows, config):
    if ([r["mode"] for r in rows] != ["single", "batch"]
            or any(r["completed"] != config["load"]["events"] or
                   any(r[k] <= 0 for k in ("transactions", "management_sql", "elapsed_us", "events_per_second"))
                   for r in rows)):
        raise ValueError("missing or inconsistent single/batch observations")
    return rows


def archive_identity(artifacts, candidate, config, *, completed=False):
    build = artifacts / "build"
    manifest = json.loads((build / "manifest.json").read_text())
    plan = manifest["plan"]
    if plan["sha"] != candidate or plan["measurement"] != config:
        raise ValueError("CI archive revision or measurement parameters mismatch")
    entries = [(i, batch) for i, batch in enumerate(manifest["groups"]["providers"])
               if batch["role"] == "measurement" and any(
                   ["rss-projection-postgres", "projection.batch_comparison"] in t["risks"]
                   for t in batch["tests"])]
    if len(entries) != 1:
        raise ValueError("expected one batch containing the settlement measurement")
    index, batch = entries[0]
    key = batch["archive"]
    checksum = digest(build / (key + ".tar.zst"))
    if checksum != manifest["archives"][key]["digest"]:
        raise ValueError("CI archive digest mismatch")
    manifest_sha = digest(build / "manifest.json")
    if completed:
        result = json.loads((artifacts / SAMPLE.parent / "result.json").read_text())
        if (result["group"] != "providers" or result["manifest"] != manifest_sha
                or result["exit"] != 0 or result["execution_error"] or result["profile_error"]
                or not batch_passed(batch, result["batches"][index])):
            raise ValueError("candidate measurement lacks a matching successful CI receipt")
    return {"archive": key, "sha256": checksum, "manifest_sha256": manifest_sha, "batch": index}


def fixture_start(artifacts, identity, pid):
    # Each run_group starts with an empty output directory. Bind the sample to the
    # exact test process's PostgreSQL startup evidence even when reusing the same build.
    if type(pid) is not int or pid <= 0:
        raise ValueError("invalid measurement process ID")
    metrics = artifacts / SAMPLE.parent / "fixture-metrics" / str(identity["batch"]) / f"{pid}.jsonl"
    for line in metrics.read_bytes().splitlines():
        event = json.loads(line)
        if event["provider"] == "postgres" and event["phase"] == "start-ready" and event["outcome"] == "success":
            return hashlib.sha256(line).hexdigest()
    raise ValueError("missing PostgreSQL startup evidence for the recorded measurement process")


def prepare(workspace, library, harness, env):
    extract(library, workspace)
    pins = external_pins(workspace)
    # Populate fresh Cargo homes under the library revision's original lockfile.
    subprocess.run(["cargo", "fetch", "--locked"], cwd=workspace, env=env, check=True)
    extract(harness, workspace, FIXTURE, *(f"{PACKAGE}/{p}" for p in (
        "Cargo.toml", "measurement_worker.rs", "tests/cases/support.rs", "tests/cases/workload.rs")))
    package = workspace / PACKAGE
    (package / "measurement_worker.rs").rename(package / "tests/measurement_worker.rs")
    # The #3291 baseline accepted Event directly, before PgEffect gained its associated item.
    # Only adapt the test effect signature. The measured application SQL and library stay identical to source.
    ancestry = subprocess.run([GIT, "merge-base", "--is-ancestor", TYPED_EVENT_API, library], cwd=ROOT)
    if ancestry.returncode == 1:
        support = package / "tests/cases/support.rs"
        body = support.read_text()
        declaration = "    type Item = Event;\n"
        if body.count(declaration) != 1:
            raise ValueError("cannot adapt measurement effect to the pre-typed public trait")
        support.write_text(body.replace(declaration, ""))
    else:
        ancestry.check_returncode()
    subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=workspace,
                   env=env, check=True, stdout=subprocess.DEVNULL)
    if external_pins(workspace) != pins:
        raise ValueError("measurement harness changed the external dependency pins")


def measure(workspace, library, harness, config, log):
    sample = workspace / "sample.json"
    env = os.environ | {"CI_MEASUREMENT": json.dumps(config), "PROJECTION_SAMPLE": str(sample),
                        "RSS_TEST_RUN_ID": "projection-" + uuid.uuid4().hex}
    prepare(workspace, library, harness, env)
    with log.open("w") as stream:
        output = subprocess.check_output(
            ["cargo", "test", "--no-run", "--locked", "-p", "projection-postgres-integration",
             "--test", "measurement_worker", "--message-format=json-render-diagnostics"],
            text=True, cwd=workspace, env=env, stderr=stream)
        binaries = [Path(m["executable"]) for m in map(json.loads, output.splitlines())
                    if m.get("executable") and m["target"]["name"] == "measurement_worker"]
        binary, = binaries
        checksum = digest(binary)
        subprocess.run(["cargo", "run", "--locked", "-p", "testkit", "--features", "containers",
                        "--bin", "rss-test-launcher", "--", "--", str(binary), "--exact", "record_revision_sample"],
                       cwd=workspace, env=env, check=True, stdout=stream, stderr=subprocess.STDOUT)
    return {"library_revision": library, "harness_revision": harness, "binary_sha256": checksum,
            "parameters": config, "results": check_rows(json.loads(sample.read_text()), config)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--candidate-artifacts", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--record-candidate", help=argparse.SUPPRESS)
    parser.add_argument("--binary", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    recipe = json.loads(os.environ["CI_MEASUREMENT"])
    config = recipe | {"baseline": revision(recipe["baseline"])}
    candidate = revision(args.candidate)
    if config["baseline"] == candidate:
        raise ValueError("baseline and candidate must be distinct revisions")
    if args.record_candidate:
        artifacts = (ROOT / os.environ["CI_ARTIFACTS"]).resolve()
        identity = archive_identity(artifacts, candidate, recipe)
        pid = os.getppid()  # The archived test invokes this recorder directly.
        write(artifacts / SAMPLE, {"test_pid": pid, "fixture_start_sha256": fixture_start(artifacts, identity, pid),
              "library_revision": candidate, "harness_revision": candidate,
              "binary_sha256": digest(args.binary), "ci_archive": identity, "parameters": config,
              "results": check_rows(json.loads(args.record_candidate), config)})
        return
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    result = {}
    if args.candidate_artifacts:
        artifacts = args.candidate_artifacts
        identity = archive_identity(artifacts, candidate, recipe, completed=True)
        observation = json.loads((artifacts / SAMPLE).read_text())
        if (observation["ci_archive"] != identity or observation["library_revision"] != candidate
                or observation["harness_revision"] != candidate or observation["parameters"] != config
                or observation["fixture_start_sha256"] != fixture_start(artifacts, identity, observation["test_pid"])):
            raise ValueError("candidate sample does not match the paired measurement")
        check_rows(observation["results"], config)
        result["candidate"] = observation
    for side, sha in [("baseline", config["baseline"]), ("candidate", candidate)]:
        if side not in result:
            with tempfile.TemporaryDirectory(prefix="projection-compare-") as tmp:
                result[side] = measure(Path(tmp), sha, candidate, config, output.with_suffix("." + side + ".log"))
    write(output, result)
    print(output)


if __name__ == "__main__":
    main()
