"""Replay #3375 from two immutable Git inputs in a disposable checkout.

python3 paired.py --repo /path/to/rss --driver PR_SHA --revision BASE_OR_PR_SHA \
  --output /path/to/new-run --target /path/to/cargo-target [--launcher /path/to/rss-test-launcher]

The timing and allocation binaries use the unmodified runtime. Only allocation links the counter.
Each run uses fresh build directories under --target. The diagnostic build
counts raw JSON(B) lengths at SQLx's decoder and actual prepared Audit bytes before
append. No credential or field values are recorded. Requires the pinned Rust
toolchain, PostgreSQL TLS fixture prerequisites, Docker and Python 3.11+.
"""
import argparse
import hashlib
import itertools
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

    # Server markers prove a row was actually returned under the lock. Keep the
    # function outside the attested Identity schema and out of ordinary builds.
    replace(root / PACKAGE / "tests/support/mod.rs", "        let mut c = owner.acquire().await?;", """
        sqlx::raw_sql("CREATE FUNCTION public.rss_mixed_lock_sample(kind text,ok boolean) RETURNS boolean
            LANGUAGE plpgsql VOLATILE AS $$ BEGIN IF ok THEN RAISE LOG 'RSS_MIX_HELD %',kind; END IF; RETURN ok; END $$").execute(&owner).await?;
        let mut c = owner.acquire().await?;""")
    session_sql="SELECT identity_authority.lock_session($1,$2,$3,$4,$5)"
    replace(root/"crates/identity-postgres/src/session_storage.rs",session_sql,
            "SELECT public.rss_mixed_lock_sample('session_guard',identity_authority.lock_session($1,$2,$3,$4,$5))")
    storage=root/"crates/identity-postgres/src/storage.rs"
    for name, table, column, predicate, mode in [
        ("tenant","tenants","tenant_id","tenant_id=$1::uuid","UPDATE"),
        ("tenant","tenants","tenant_id","tenant_id=$1::uuid","KEY SHARE"),
        ("account","accounts","principal_id","tenant_id=$1::uuid AND principal_id=$2","UPDATE"),
        ("account","accounts","principal_id","tenant_id=$1::uuid AND principal_id=$2","SHARE"),
    ]:
        sql=f"SELECT {column} FROM identity_authority.{table} WHERE {predicate} FOR {mode}"
        replace(storage, '"'+sql+'"', '"'+f"WITH locked AS MATERIALIZED ({sql}) SELECT {column}, public.rss_mixed_lock_sample('{name}',true) FROM locked"+'"' )
    replace(root/"crates/ledger-postgres/src/repository.rs","SELECT 1 FROM rss_ledger.prepare_append",
            "SELECT 1,public.rss_mixed_lock_sample('ledger',true) FROM rss_ledger.prepare_append")


def validate_samples(log, lane):
    measured = lane == "time"
    count = 160 if measured else 32
    expected=set(itertools.product(("Single","SameTenant","MultiTenant"),(False,True),
        ("Directory","Active","Trust","Password"),(1,8,16),range(3 if measured else 1)))
    passed=False
    holds=set()
    with log.open() as lines:
        for line in lines:
            if line.startswith("test result: ok. 1 passed; 0 failed;"):
                passed=True
            elif line.startswith("MIX_PG "):
                metric=json.loads(line.split(" ",1)[1])
                if metric[2]=="hold_to_settlement_us":
                    holds.add(metric[3])
            elif line.startswith("IDENTITY_MIX "):
                sample=json.loads(line.split(" ",1)[1])
                window=sample["sample"]
                key=(sample["distribution"],sample["ledger"],window["work"],window["lanes"],sample["round"])
                if key not in expected or sample["trace"] != (lane=="diag"):
                    raise ValueError(f"unexpected or duplicate {lane} sample: {key}")
                expected.remove(key)
                rows=window["rows"]
                if sorted(row[0] for row in rows)!=list(range(count)):
                    raise ValueError(f"request sample mismatch: {key}")
                if lane=="alloc" and not any(row[4]>0 and row[5]>0 for row in rows):
                    raise ValueError(f"missing allocation samples: {key}")
                if lane=="diag" and not all(row[6]["wire_rows"]>0 and row[6]["plans"]>0 for row in rows):
                    raise ValueError(f"missing diagnostic fields: {key}")
    if not passed or expected:
        raise ValueError(f"{lane} runtime test or measurement matrix incomplete: {len(expected)} groups missing")
    if lane=="diag" and not {"ledger","session_guard","tenant"} <= holds:
        raise ValueError("missing positive lock samples in diagnostic run")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["repo", "driver", "revision", "output", "target"]:
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--launcher", type=Path)
    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    target_parent=Path(args.target).resolve()
    target_parent.mkdir(parents=True,exist_ok=True)
    env = os.environ.copy()
    for key in ("RSS_AUTH_TRACE", "RSS_MIX_ALLOCATIONS"):
        env.pop(key, None)
    def rev(ref):
        return subprocess.check_output(["/usr/bin/git","-C",repo,"rev-parse","--verify",ref+"^{commit}"],text=True).strip()
    identity = {"revision":rev(args.revision),"driver":rev(args.driver),"binaries":{}}
    with tempfile.TemporaryDirectory(prefix="rss-3375-") as path, tempfile.TemporaryDirectory(prefix=identity["revision"][:12]+"-",dir=target_parent) as builds:
        root = Path(path)
        archive(repo, identity["revision"], root)
        files = [PACKAGE / p for p in ("Cargo.toml","tests/support/federation.rs","tests/support/mod.rs","tests/support/measure")]
        archive(repo, identity["driver"], root, files)
        # Only the consumer's explicit driver dependencies change on an older snapshot.
        old = root / "Cargo.lock"
        current = subprocess.check_output(["/usr/bin/git","-C",repo,"show",identity["driver"]+":Cargo.lock"],text=True)
        entry = r'(?ms)^name = "identity-postgres-integration"\n.*?(?=\n\n)'
        old.write_text(re.sub(entry, re.search(entry,current)[0], old.read_text(), count=1))
        env["CARGO_TARGET_DIR"]=str(Path(builds)/"time")
        if args.launcher:
            launcher = args.launcher.resolve()
        else:
            run(["cargo","build","--release","--locked","-p","testkit","--features","containers","--bin","rss-test-launcher"],cwd=root,env=env)
            launcher = Path(env["CARGO_TARGET_DIR"])/"release/rss-test-launcher"
        identity["launcher_sha256"]=digest(launcher)
        identity["toolchain"]=subprocess.check_output(["rustc","-Vv"],cwd=root,text=True)
        for lane in ["time","alloc","diag"]:
            # Cargo local freshness uses mtimes. Each lane starts empty, even when
            # the caller reuses the target parent or repeats a revision.
            env["CARGO_TARGET_DIR"]=str(Path(builds)/lane)
            features=["--features","measure-allocations"] if lane=="alloc" else []
            if lane=="diag":
                meta=json.loads(subprocess.check_output(["cargo","metadata","--locked","--format-version","1"],cwd=root,env=env))
                instrument(root,meta)
                run(["cargo","update","--offline","-p","sqlx-postgres"],cwd=root,env=env)
            graph=subprocess.check_output(["cargo","tree","--locked","-p","identity-postgres-integration","-e","normal,build,dev",*features],cwd=root,env=env,text=True)
            if ("allocation-counter v" in graph)!=(lane=="alloc"):
                raise ValueError("allocation counter must only link into the allocation binary")
            with (output/f"{lane}-build.log").open("w+") as f:
                run(["cargo","test","--release","--locked","--no-run","-p","identity-postgres-integration","--test","suite",*features],cwd=root,env=env,stdout=f,stderr=f)
                f.seek(0)
                binary=Path(re.findall(r"Executable tests/suite.rs \(([^)]+)\)",f.read())[-1])
                if not binary.is_absolute(): binary=root/binary
                if not binary.resolve().is_relative_to(Path(env["CARGO_TARGET_DIR"]).resolve()) or not binary.is_file():
                    raise ValueError("test executable does not belong to the fresh lane target")
            lane_env=env | {"RSS_TEST_RUN_ID":"mixed-"+os.urandom(8).hex()}
            if lane=="diag": lane_env["RSS_AUTH_TRACE"]="1"
            if lane=="alloc": lane_env["RSS_MIX_ALLOCATIONS"]="1"
            with (output/f"{lane}.log").open("wb") as f:
                run([launcher,"--",binary,TEST,"--exact","--ignored","--nocapture"],cwd=root,env=lane_env,stdout=f,stderr=f)
            validate_samples(output/f"{lane}.log",lane)
            identity["binaries"][lane]=digest(binary)
            (output/"identity.json").write_text(json.dumps(identity,indent=2)+"\n")


if __name__=="__main__":
    main()
