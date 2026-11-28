"""Replay #3375 from two immutable Git inputs in a disposable checkout.

python3 paired.py --repo /path/to/rss --driver PR_SHA --revision BASE_OR_PR_SHA \
  --output /path/to/new-run --target /path/to/cargo-target [--launcher /path/to/rss-test-launcher]

The timing and allocation binaries use the unmodified runtime. The diagnostic build
counts raw JSON(B) lengths at SQLx's decoder and actual prepared Audit bytes before
append. No credential or field values are recorded. Requires the pinned Rust
toolchain, PostgreSQL TLS fixture prerequisites, Docker and Python 3.11+.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

PACKAGE = Path("tests/identity-postgres-integration")
TEST = "support::measure::mixed::mixed_load"


def run(args, **kw):
    return subprocess.run(args, check=True, **kw)


def archive(repo, sha, directory, paths=()):
    with subprocess.Popen(["/usr/bin/git", "-C", repo, "archive", sha, *paths], stdout=subprocess.PIPE) as source:
        run(["tar", "-xf", "-", "-C", directory], stdin=source.stdout)
        if source.wait():
            raise RuntimeError("git archive failed")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instrument(root, metadata):
    # Patch a private copy of exactly the dependency selected by this build.
    package, = [p for p in metadata["packages"] if p["name"] == "sqlx-postgres"]
    if package["version"] != "0.9.0":
        raise ValueError("check the row-decoder probe against the locked SQLx revision")
    dep = root / "mixed-sqlx-postgres"
    shutil.copytree(Path(package["manifest_path"]).parent, dep)

    def replace(path, marker, replacement):
        data = path.read_text()
        if data.count(marker) != 1:
            raise ValueError(f"diagnostic seam changed in {path}")
        path.write_text(data.replace(marker, replacement))

    replace(dep / "src/connection/executor.rs", "                        r#yield!(Either::Right(row));", """
                        let bytes: u64 = metadata.columns.iter().enumerate()
                            .filter(|(_, c)| matches!(c.type_info.oid().map(|o| o.0), Some(114 | 3802)))
                            .filter_map(|(i, _)| row.data.get(i)).map(|v| v.len() as u64).sum();
                        tracing::info!(target: "mixed_cost::wire", json_bytes=bytes);
                        r#yield!(Either::Right(row));""")
    with (root / "Cargo.toml").open("a") as f:
        f.write('\n[patch.crates-io.sqlx-postgres]\npath="mixed-sqlx-postgres"\n')
    replace(root / "crates/identity-postgres/Cargo.toml", "[dependencies]", "[dependencies]\ntracing.workspace = true")
    audit = root / "crates/identity-postgres/src/audit/mod.rs"
    replace(audit, "    let records = events", "    let prepare_start=std::time::Instant::now();\n    let records = events")
    replace(audit, "    budget\n        .append_batch_in(tx, integrity, budget.try_admit(&records)?)", """
    let prepared_us=prepare_start.elapsed().as_micros() as u64;
    let admitted=budget.try_admit(&records);
    tracing::info!(target:"mixed_cost::prepare",
        prepared_bytes=records.iter().map(|r|r.canonical_bytes().len() as u64).sum::<u64>(),
        prepare_us=prepared_us, busy=u64::from(matches!(&admitted,Err(rss_audit_postgres::Error::WriteBusy))));
    budget
        .append_batch_in(tx, integrity, admitted?)""")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["repo", "driver", "revision", "output", "target"]:
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--launcher", type=Path)
    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    env = os.environ | {"CARGO_TARGET_DIR": str(Path(args.target).resolve())}
    for key in ("RSS_AUTH_TRACE", "RSS_MIX_ALLOCATIONS"):
        env.pop(key, None)
    def rev(ref):
        return subprocess.check_output(["/usr/bin/git","-C",repo,"rev-parse","--verify",ref+"^{commit}"],text=True).strip()
    identity = {"revision":rev(args.revision),"driver":rev(args.driver),"binaries":{}}
    with tempfile.TemporaryDirectory(prefix="rss-3375-") as path:
        root = Path(path)
        archive(repo, identity["revision"], root)
        files = [PACKAGE / p for p in ("Cargo.toml","tests/support/federation.rs","tests/support/mod.rs","tests/support/measure")]
        archive(repo, identity["driver"], root, files)
        # Only the consumer's explicit driver dependencies change on an older snapshot.
        old = root / "Cargo.lock"
        current = subprocess.check_output(["/usr/bin/git","-C",repo,"show",identity["driver"]+":Cargo.lock"],text=True)
        entry = r'(?ms)^name = "identity-postgres-integration"\n.*?(?=\n\n)'
        old.write_text(re.sub(entry, re.search(entry,current)[0], old.read_text(), count=1))
        if args.launcher:
            launcher = args.launcher.resolve()
        else:
            run(["cargo","build","--release","--locked","-p","testkit","--features","containers","--bin","rss-test-launcher"],cwd=root,env=env)
            launcher = Path(env["CARGO_TARGET_DIR"])/"release/rss-test-launcher"
        identity["launcher_sha256"]=digest(launcher)
        identity["toolchain"]=subprocess.check_output(["rustc","-Vv"],cwd=root,text=True)
        for lane in ["time","alloc","diag"]:
            if lane=="diag":
                meta=json.loads(subprocess.check_output(["cargo","metadata","--locked","--format-version","1"],cwd=root,env=env))
                instrument(root,meta)
                run(["cargo","update","--offline","-p","sqlx-postgres"],cwd=root,env=env)
            with (output/f"{lane}-build.log").open("w+") as f:
                run(["cargo","test","--release","--locked","--no-run","-p","identity-postgres-integration","--test","suite"],cwd=root,env=env,stdout=f,stderr=f)
                f.seek(0)
                binary=Path(re.findall(r"Executable tests/suite.rs \(([^)]+)\)",f.read())[-1])
                if not binary.is_absolute(): binary=root/binary
            identity["binaries"][lane]=digest(binary)
            lane_env=env | {"RSS_TEST_RUN_ID":"mixed-"+os.urandom(8).hex()}
            if lane=="diag": lane_env["RSS_AUTH_TRACE"]="1"
            if lane=="alloc": lane_env["RSS_MIX_ALLOCATIONS"]="1"
            with (output/f"{lane}.log").open("wb") as f:
                run([launcher,"--",binary,TEST,"--exact","--ignored","--nocapture"],cwd=root,env=lane_env,stdout=f,stderr=f)
            (output/"identity.json").write_text(json.dumps(identity,indent=2)+"\n")


if __name__=="__main__":
    main()
