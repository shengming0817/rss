#!/usr/bin/env python3
"""Compare two production revisions using the same Device Command PG measurement harness."""
import argparse
import json
import hashlib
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
    with log.open("x") as stream:
        def run(command, **kwargs):
            print("$ " + " ".join(command), file=stream, flush=True)
            subprocess.run(command, cwd=tree, env=env, stderr=stream, check=True, **kwargs)

        extract(sha, tree)
        pins = external_pins(tree)
        # Fetch the unmodified revision under its original lock before adding test edges.
        run(["cargo", "fetch", "--locked"], stdout=stream)
        shutil.rmtree(tree / PACKAGE, ignore_errors=True)
        extract(harness, tree, [PACKAGE, *SHARED])
        run(["cargo", "metadata", "--offline", "--format-version", "1"], stdout=subprocess.DEVNULL)
        if external_pins(tree) != pins:
            raise ValueError(f"harness overlay changed external dependency pins at {sha}")
        env = env | {"CI_MEASUREMENT": json.dumps(recipe), "RSS_TEST_RUN_ID": "rss-compare-" + uuid.uuid4().hex}
        run(["cargo", "run", "--locked", "-p", "testkit", "--features", "containers",
             "--bin", "rss-test-launcher", "--", "--", "cargo", "test", "--locked",
             "-p", "device-command-postgres-integration", "--test", "suite", ENTRY,
             "--", "--exact", "--ignored", "--nocapture"], stdout=stream)
    lines = log.read_text().splitlines()
    if not any(f"test {ENTRY} ... ok" in line for line in lines):
        raise ValueError(f"missing successful measurement test in {log}")
    return {"revision": sha, "harness": harness, "samples": samples(lines, recipe)}


def samples(lines, recipe):
    rows = [json.loads(line.strip()) for line in lines if line.strip().startswith('{"active":')]
    expected = [(n, contended) for n in recipe["load"]["active"] for contended in (False, True)]
    if ([(r["active"], r["contended"]) for r in rows] != expected
            or any(r["parameters"] != recipe or r["measurement"] != "authority-cost" for r in rows)):
        raise ValueError("missing, duplicate or mismatched measurement samples")
    return rows


def ci_receipt(sha, recipe, output):
    # A private artifact directory and output stream belong to this exact Make invocation.
    # Join after the runner reports success. The test never attests its own archive.
    if sha != revision("HEAD"):
        raise ValueError("CI measurement must run on the checked-out candidate")
    with tempfile.TemporaryDirectory(prefix="rss-authority-ci-") as tmp:
        artifacts = Path(tmp)
        log = artifacts / "authority.log"
        env = os.environ | {"CI_MEASUREMENT": json.dumps(recipe), "NEXTEST_SUCCESS_OUTPUT": "immediate"}
        with log.open("w") as stream:
            rc = subprocess.run(["make", "ci", "CI_PART=tests", "CI_PLAN=",
                                 "CI_FILTER=package(=device-command-postgres-integration) and test(=" + ENTRY + ")",
                                 f"CI_ARTIFACTS={artifacts}"], cwd=ROOT, env=env,
                                stdout=stream, stderr=subprocess.STDOUT).returncode
        shutil.copyfile(log, output / "ci.log")
        if rc:
            raise RuntimeError(f"measurement failed; see {output / 'ci.log'}")
        encoded = (artifacts / "build/manifest.json").read_bytes()
        manifest = json.loads(encoded)
        verdict = json.loads((artifacts / "results/providers/result.json").read_text())
        digest = hashlib.sha256(encoded).hexdigest()
        if (verdict["manifest"] != digest or verdict["exit"] != 0 or verdict["group"] != "providers"
                or manifest["plan"]["sha"] != sha or manifest["plan"]["measurement"] != recipe):
            raise ValueError("runner verdict, candidate, recipe and manifest do not agree")
        batch, = verdict["batches"]
        entry, = batch["entries"]
        expected_binary = "device-command-postgres-integration::suite"
        if (batch["role"] != "measurement" or batch["exit"] != 0 or entry["status"] != "passed"
                or entry["name"] != ENTRY or entry["binary"] != expected_binary):
            raise ValueError("runner did not confirm the selected measurement entry")
        archive = manifest["archives"][batch["archive"]]
        planned, = manifest["groups"]["providers"]
        if planned["archive"] != batch["archive"] or planned["role"] != batch["role"]:
            raise ValueError("executed batch differs from archived batch")
        receipt = {"candidate": sha, "manifest_sha256": digest, "batch": batch["archive"],
                   "binary": entry["binary"], "entry": ENTRY, "role": batch["role"],
                   "archive_sha256": archive["digest"], "cargo_args": archive["cargo_args"],
                   "features": archive["features"], "platforms": archive["platforms"],
                   "toolchain": manifest["toolchain"], "samples": samples(log.read_text().splitlines(), recipe)}
        shutil.copyfile(artifacts / "build/manifest.json", output / "manifest.json")
        shutil.copyfile(artifacts / "results/providers/result.json", output / "result.json")
        (output / "measurement.json").write_text(json.dumps(receipt, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci", action="store_true", help="save one verified nextest archive receipt")
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    recipe = json.loads(os.environ["CI_MEASUREMENT"])
    recipe["baseline"] = revision(recipe["baseline"])
    candidate = revision(args.candidate)
    if not args.ci and candidate == recipe["baseline"]:
        raise ValueError("choose distinct baseline and candidate revisions")
    # A unique directory keeps both logs available even if the second execution fails.
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    if args.ci:
        ci_receipt(candidate, recipe, output)
        print(output)
        return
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
