#!/usr/bin/env python3
"""Select affected workspace packages and provider tests from a Git revision range."""

from __future__ import annotations

from contextlib import contextmanager
from functools import cache
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import sys
import tempfile
import tomllib


sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_risk

QUERY_TIMEOUT_SECONDS = 120
SELECTOR_FILES = {"hack/ci-impact.py", "hack/ci_risk.py", "hack/tests/test_ci_impact.py", "hack/tests/test_ci_risk.py"}
GLOBAL_FILES = {
    "Makefile",
    "clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
}
GLOBAL_PREFIXES = (
    ".cargo/",
    ".config/",
    ".github/actions/",
    ".github/scripts/",
    ".github/workflows/",
)
ROOT_DOCS = {
    "AGENTS.md",
    "CHANGELOG.md",
    "CLAUDE.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
    "LICENSE",
    "LICENSE.md",
    "MAINTAINERS.md",
    "README.md",
    "RELEASES.md",
    "SECURITY.md",
}


class SelectionError(Exception):
    def __init__(self, reason: str, path: str | None = None) -> None:
        self.reason = reason
        self.path = path


def query(command: list[str], *, phase: str, cwd=None, env=None) -> subprocess.CompletedProcess[bytes]:
    """Bound one selector query, including children holding its output pipes or locks."""
    child = None
    cancelled = None

    def kill_group():
        if child is not None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def cancel(signum, _frame):
        nonlocal cancelled
        cancelled = signum
        kill_group()

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    previous = {sig: signal.signal(sig, cancel) for sig in signals}
    try:
        with subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            # A signal during Popen is recorded before the group is available.
            if cancelled is not None:
                kill_group()
            try:
                stdout, stderr = child.communicate(timeout=QUERY_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired as error:
                kill_group()
                raise SelectionError(f"{phase}-timeout") from error
            return subprocess.CompletedProcess(command, child.returncode, stdout, stderr)
    except OSError as error:
        raise SelectionError(f"{phase}-unavailable") from error
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if cancelled is not None:
            raise SystemExit(128 + cancelled)


@cache
def local_git_variables() -> set[str]:
    result = query(["/usr/bin/git", "rev-parse", "--local-env-vars"], phase="git-environment")
    if result.returncode:
        raise SelectionError("git-environment-unavailable")
    return set(result.stdout.decode().splitlines())


def repository_env() -> dict[str, str]:
    # Each command has an explicit repository cwd. In particular, a snapshot
    # must never inherit the calling hook's GIT_DIR, GIT_WORK_TREE or index.
    local = local_git_variables()
    return {key: value for key, value in os.environ.items() if key not in local}


def run(command: list[str], *, cwd: Path, phase: str = "diff") -> subprocess.CompletedProcess[bytes]:
    return query(command, phase=phase, cwd=cwd, env=repository_env())


def parse_args(arguments: list[str]) -> tuple[str, str]:
    if len(arguments) != 4 or arguments[0] != "--base" or arguments[2] != "--head":
        raise SelectionError("invalid-arguments")
    if not arguments[1] or not arguments[3]:
        raise SelectionError("invalid-arguments")
    return arguments[1], arguments[3]


def valid_path(raw: str) -> bool:
    path = PurePosixPath(raw)
    return bool(raw) and not path.is_absolute() and ".." not in path.parts


def changed_paths(root: Path, base: str, head: str) -> list[tuple[str, str]]:
    result = run(
        [
            "/usr/bin/git",
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            base,
            head,
            "--",
        ],
        cwd=root,
    )
    if result.returncode != 0:
        raise SelectionError("diff-unavailable")
    try:
        fields = result.stdout.decode("utf-8").split("\0")
    except UnicodeDecodeError as error:
        raise SelectionError("diff-invalid") from error
    if fields and fields[-1] == "":
        fields.pop()

    changes: list[tuple[str, str]] = []
    cursor = 0
    while cursor < len(fields):
        status = fields[cursor]
        cursor += 1
        if not status or status not in ("A", "D", "M"):
            raise SelectionError("diff-invalid")
        if cursor == len(fields) or not valid_path(fields[cursor]):
            raise SelectionError("diff-invalid")
        changes.append((status, fields[cursor]))
        cursor += 1
    return changes


def is_global(path: str) -> bool:
    return (
        path in GLOBAL_FILES
        or any(path.startswith(prefix) for prefix in GLOBAL_PREFIXES)
    )


def is_docs(path: str) -> bool:
    return (
        path.startswith("docs/")
        or path.startswith(".github/project-template/")
        or path in ROOT_DOCS
        or (path.endswith(".md") and path.startswith((".claude/skills/", ".codex/skills/")))
    )


def metadata(root: Path) -> dict:
    result = run(["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
                 cwd=root, phase="metadata")
    if result.returncode != 0:
        raise SelectionError("metadata-unavailable")
    try:
        document = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SelectionError("metadata-invalid") from error
    if not isinstance(document, dict):
        raise SelectionError("metadata-invalid")
    return document


def workspace_graph(root: Path, document: dict) -> tuple[
    list[tuple[PurePosixPath, str]], dict[str, set[str]], set[str]
]:
    try:
        metadata_root = Path(document["workspace_root"]).resolve()
        members = set(document["workspace_members"])
        packages = document["packages"]
        nodes = document["resolve"]["nodes"]
    except (KeyError, TypeError) as error:
        raise SelectionError("metadata-invalid") from error
    if metadata_root != root:
        raise SelectionError("workspace-root-mismatch")

    id_to_name: dict[str, str] = {}
    roots: list[tuple[PurePosixPath, str]] = []
    proc_macros: set[str] = set()
    try:
        for package in packages:
            package_id = package["id"]
            if package_id not in members:
                continue
            name = package["name"]
            manifest = Path(package["manifest_path"]).resolve()
            package_root = manifest.parent.relative_to(root)
            relative = PurePosixPath(package_root.as_posix())
            if ".." in relative.parts:
                raise ValueError("path escape")
            id_to_name[package_id] = name
            roots.append((relative, name))
            if any("proc-macro" in target["kind"] for target in package["targets"]):
                proc_macros.add(name)
    except (KeyError, TypeError, ValueError) as error:
        raise SelectionError("metadata-invalid") from error
    if set(id_to_name) != members:
        raise SelectionError("metadata-invalid")
    roots.sort(key=lambda item: (-len(item[0].parts), item[0].as_posix()))

    reverse = {name: set() for name in id_to_name.values()}
    dependencies = {name: set() for name in reverse}
    seen_nodes: set[str] = set()
    try:
        for node in nodes:
            node_id = node["id"]
            if node_id in seen_nodes:
                raise ValueError("duplicate resolve node")
            seen_nodes.add(node_id)
            dependent = id_to_name.get(node_id)
            if dependent is None:
                continue
            for dependency in node["deps"]:
                dependency_name = id_to_name.get(dependency["pkg"])
                if dependency_name is not None:
                    reverse[dependency_name].add(dependent)
                    dependencies[dependent].add(dependency_name)
    except (KeyError, TypeError, ValueError) as error:
        raise SelectionError("metadata-invalid") from error
    if seen_nodes.intersection(members) != members:
        raise SelectionError("metadata-invalid")
    # A procedural macro can get generated source from workspace dependencies.
    return roots, reverse, package_closure(proc_macros, dependencies)


def owner(path: str, roots: list[tuple[PurePosixPath, str]]) -> str | None:
    candidate = PurePosixPath(path)
    for package_root, name in roots:
        if candidate == package_root or package_root in candidate.parents:
            return name
    return None


def package_closure(seeds: set[str], edges: dict[str, set[str]]) -> set[str]:
    selected = set(seeds)
    pending = list(seeds)
    while pending:
        dependency = pending.pop()
        for neighbor in edges.get(dependency, set()):
            if neighbor not in selected:
                selected.add(neighbor)
                pending.append(neighbor)
    return selected


def git(root: Path, *arguments: str, phase: str = "diff") -> bytes:
    result = run(["/usr/bin/git", *arguments], cwd=root, phase=phase)
    if result.returncode:
        raise SelectionError(f"{phase}-unavailable")
    return result.stdout


@contextmanager
def checkout(root: Path, revision: str):
    """Read Cargo inputs from this revision without changing the caller's checkout."""
    sha = git(root, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    if git(root, "rev-parse", "HEAD").decode().strip() == sha and not git(
        root, "status", "--porcelain", "--untracked-files=normal"
    ):
        yield root
        return
    with tempfile.TemporaryDirectory(prefix="rss-impact-") as directory:
        snapshot = Path(directory).resolve() / "repo"
        git(root, "clone", "--quiet", "--shared", "--no-checkout", "--", str(root), str(snapshot), phase="git-clone")
        git(snapshot, "-c", "core.hooksPath=" + os.devnull, "checkout", "--quiet", "--detach", sha, phase="git-checkout")
        yield snapshot


def read_toml(path: Path) -> dict:
    with path.open("rb") as source:
        return tomllib.load(source)


def workspace_inputs(root: Path) -> tuple[dict, dict]:
    manifest = read_toml(root / "Cargo.toml")
    workspace = manifest["workspace"]
    workspace.pop("members", None)
    dependencies = workspace.pop("dependencies", {})
    return manifest, dependencies


def inherited_dependencies(manifest: dict) -> set[str]:
    names = set()
    for table in (manifest, *manifest.get("target", {}).values()):
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in table.get(kind, {}).items():
                if isinstance(spec, dict) and spec.get("workspace"):
                    names.add(name)
    return names


def lock_packages(root: Path) -> dict:
    return {(p["name"], p["version"], p.get("source")): p
            for p in read_toml(root / "Cargo.lock")["package"]}


def package_tree(root: Path, package: str) -> str:
    # Cargo resolves features for the selected consumer. A workspace-wide union
    # would make a new, unrelated member's provider features look like changes.
    result = run(["cargo", "tree", "--locked", "--all-features", "--target", "all",
                  "--package", package, "--prefix", "depth", "--format", "{p} {f}"], cwd=root,
                 phase=f"cargo-tree-{package}")
    if result.returncode:
        raise SelectionError(f"cargo-tree-{package}-unavailable")
    return result.stdout.decode().replace("(" + str(root) + "/", "(./")


def graph_changes(before: Path, after: Path, old_roots, new_roots) -> set[str]:
    old_config, old_deps = workspace_inputs(before)
    new_config, new_deps = workspace_inputs(after)
    if old_config != new_config:
        raise SelectionError("global-input")
    changed_deps = {key for key in old_deps.keys() | new_deps.keys()
                    if old_deps.get(key) != new_deps.get(key)}
    old = {name: path for path, name in old_roots}
    new = {name: path for path, name in new_roots}
    affected = old.keys() ^ new.keys()
    old_lock, new_lock = lock_packages(before), lock_packages(after)
    # Adding only new lock records cannot alter an existing resolution.
    check_trees = any(new_lock.get(key) != data for key, data in old_lock.items())
    # Cargo tree abbreviates Git revisions and omits registry checksums. Match
    # complete lock identities for packages whose printed name/version collides.
    identities = {}
    for key in old_lock.keys() | new_lock.keys():
        identities.setdefault(key[:2], set()).add(key[2])
    sensitive = {key[:2] for key in old_lock.keys() | new_lock.keys()
                 if old_lock.get(key) != new_lock.get(key) and (
                     len(identities[key[:2]]) > 1 or
                     (key in old_lock and key in new_lock and
                      old_lock[key].get("checksum") != new_lock[key].get("checksum")))}
    for name in old.keys() & new.keys():
        if changed_deps and changed_deps & inherited_dependencies(
            read_toml(after / new[name] / "Cargo.toml")
        ):
            affected.add(name)
        elif check_trees:
            previous = package_tree(before, name)
            current = package_tree(after, name)
            if previous != current or sensitive.intersection(
                re.findall(r"^\d+([\w-]+) v(\S+)", previous + current, re.MULTILINE)
            ):
                affected.add(name)
    return affected


def check_fixture_aliases(root: Path, revision: str, fixtures: set[str]) -> None:
    """Literal source references cannot enumerate readers through a filesystem alias."""
    if not fixtures:
        return
    entries = git(root, "ls-tree", "-rz", revision, phase="git-fixture-tree").split(b"\0")
    links = [os.fsdecode(entry.split(b"\t", 1)[1]) for entry in entries if entry.startswith(b"120000 ")]
    if not links:
        return
    with checkout(root, revision) as snapshot:
        inputs = {(snapshot / fixture).resolve(strict=True) for fixture in fixtures}
        for link in links:
            try:
                target = (snapshot / link).resolve()
            except (OSError, RuntimeError) as error:
                raise SelectionError("unknown-fixture-owner") from error
            # A directory or file alias can be used from another package without
            # any occurrence of "fixtures" or the canonical filename in its source.
            if any(target == item or target in item.parents for item in inputs):
                raise SelectionError("shared-fixture-alias")


def fixture_readers(root: Path, revision: str, path: str, roots, macro_sources: set[str]) -> set[tuple[str, str]]:
    # Shared fixture imports use literal paths. Include unresolved directory
    # references conservatively (e.g. a build script constructing a filename).
    fixture = PurePosixPath(path)
    basename = fixture.name
    tree = git(root, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{tree}}").decode().strip()
    result = run(["/usr/bin/git", "grep", "-I", "-l", "-z", "-F", "-e", basename,
                  "-e", "fixtures", tree, "--"], cwd=root)
    if result.returncode not in (0, 1):
        raise SelectionError("diff-unavailable")
    direct = re.compile(r'\binclude(?:_bytes|_str)?\s*!\s*\(\s*"([^"\\\r\n]+)"\s*,?\s*\)')
    module_path = re.compile(r'#\[\s*path\s*=\s*"([^"\\]+)"')
    directory = re.compile(r"""(?:["'/])fixtures(?:[/{"']|$)""")
    readers = set()
    for entry in result.stdout.decode().split("\0")[:-1]:
        filename = entry.split(":", 1)[1]
        if is_docs(filename) or filename in SELECTOR_FILES:
            continue
        # Read the committed source so a Rust include can span multiple lines.
        source = git(root, "show", entry, phase="git-fixture-source").decode()
        package = owner(filename, roots)
        if package is None:
            if basename in source or "tests/fixtures" in source:
                raise SelectionError("unknown-fixture-owner")
            continue
        # Only direct literal Rust includes have a known source-relative base.
        # Any remaining constructed filename or directory could read this fixture.
        imports = direct.findall(source)
        # Macro expansions can resolve includes relative to a different file.
        # Keep literal references in sources that can generate those expansions.
        may_generate = package in macro_sources or re.search(r"\b(?:macro_rules|macro)\b", source)
        remainder = source if may_generate else direct.sub("", source)
        # #[path] may name a module file or an inline module directory.
        # Any ancestor of the input can be that directory, including dotted names.
        attrs = module_path.findall(source)
        remainder = module_path.sub("", remainder)
        if (any(posixpath.normpath(posixpath.join(posixpath.dirname(filename), value)) == path
                for value in imports) or any(
                    PurePosixPath(value).name in (*fixture.parts, "", "..")
                    for value in attrs
                ) or basename in remainder or directory.search(remainder)):
            readers.add((package, filename))
    if not readers:
        raise SelectionError("unknown-fixture-owner")
    return readers


def catalog(root, *, require=True):
    result = run(['cargo', 'metadata', '--locked', '--no-deps', '--format-version', '1'],
                 cwd=root, phase='target-metadata')
    if result.returncode:
        raise SelectionError('target-metadata-unavailable')
    return ci_risk.declarations(root, json.loads(result.stdout), require=require)


def consumer_tree(root, group):
    # Cargo owns optional, target, build and test dependency resolution for this consumer.
    command = ['cargo', 'tree', '--locked', '-p', group['consumer'],
               '--prefix', 'none', '--format', '{p}|{f}', *ci_risk.feature_args(group)]
    result = run(command, cwd=root, phase='consumer-tree')
    if result.returncode:
        raise SelectionError('consumer-tree-unavailable')
    members = {}
    for line in result.stdout.decode().splitlines():
        package, separator, flags = line.removesuffix(' (*)').partition('|')
        if not separator:
            continue  # Cargo's dev/build-dependencies headings.
        match = re.fullmatch(r'(\S+) v\S+ \((.+)\)', package)
        if match and Path(match[2]).is_relative_to(root):
            members.setdefault(match[1], set()).update(filter(None, flags.split(',')))
    if group['consumer'] not in members:
        raise SelectionError('consumer-tree-invalid')
    return members


def selection(full, packages, reasons, groups):
    return dict(full=full, packages=sorted(packages), reasons=sorted(reasons), risk_groups=groups)


def decisions(groups, evidence):
    return [group | {'triggers': sorted(evidence.get(key, []), key=lambda r: tuple(r.values())),
                     'reason': 'input-match' if evidence.get(key) else 'no-related-input'}
            for key, group in sorted(groups.items())]


def analyze_side(root, revision, changes, facts, groups, seeds, evidence, *, old):
    roots, reverse, macros = workspace_graph(root, facts)
    package_paths = {name: path for path, name in roots}
    test_only = {p['name'] for p in facts['packages'] if p['id'] in facts['workspace_members']
                 and all(t['kind'] == ['test'] for t in p['targets'])}
    readmes = {str(package_paths[p['name']] / p['readme']) for p in facts['packages']
               if p['id'] in facts['workspace_members'] and p.get('readme')}
    explicit = {key: [(path, 'workspace-input') for _, path in changes
                      if ci_risk.hits(path, group['workspace_inputs'])]
                for key, group in groups.items()}
    inputs = {}
    fixtures = {path for _, path in changes if path.startswith('tests/fixtures/')}
    check_fixture_aliases(root, revision, fixtures)
    for status, path in changes:
        if path in ('Cargo.toml', 'Cargo.lock'):
            continue
        if path in fixtures:
            for package, reader in fixture_readers(root, revision, path, roots, macros):
                inputs.setdefault(package, []).append((path, reader, status))
        else:
            package = owner(path, roots)
            if package is None:
                # A positive declaration identifies one reader. Without a Cargo owner,
                # the set of other readers is unknown, so keep the workspace fallback.
                raise SelectionError('unowned-deletion' if status == 'D' else 'unknown-path', path)
            inputs.setdefault(package, []).append((path, '', status))
    for package in seeds:
        inputs.setdefault(package, []).extend((path, '', status) for status, path in changes
                                               if path in ('Cargo.toml', 'Cargo.lock'))
    affected = package_closure(set(inputs) | seeds, reverse)
    trees, private, modules = {}, {}, {}
    targets = {g['source'] for g in groups.values()}
    input_gates = {}
    for group in groups.values():
        for path in group['inputs']:
            input_gates.setdefault(group['owner_package'], {}).setdefault(path, set()).add(group.get('inputs_feature'))
        profile = (group['consumer'], group['default'], tuple(group['features']))
        private.setdefault((profile, group['owner_package']), []).extend(group['inputs'])
        modules.setdefault((profile, group['binary']), []).extend(group['test_inputs'])
    for key, group in groups.items():
        consumer = group['consumer']
        if not explicit[key] and consumer not in affected:
            continue
        profile = (consumer, group['default'], tuple(group['features']))
        if profile not in trees:
            trees[profile] = consumer_tree(root, group)
        tree = trees[profile]
        if group['owner_package'] not in tree:
            raise ValueError(f'{key}: production owner absent from consumer profile')
        gate = group.get('inputs_feature')
        if gate and gate not in tree[group['owner_package']]:
            raise ValueError(f'{key}: private input feature absent from consumer profile')
        matches = [(path, reason, '') for path, reason in explicit[key]]
        for package in inputs.keys() & tree.keys():
            for path, reader, status in inputs[package]:
                gates = {feature for rule, features in input_gates.get(package, {}).items()
                         if ci_risk.hits(path, (rule,)) for feature in features}
                if gates and None not in gates and gates.isdisjoint(tree[package]):
                    continue
                reason, compiled = 'shared-or-unmapped', ''
                if ci_risk.hits(path, group['scale_inputs']):
                    reason = 'scale-input'
                elif group['role'] == 'scale' and (path in readmes or ci_risk.hits(path, group['scale_excludes'])):
                    continue
                elif path == group['source']:
                    reason = 'test-target'
                elif ci_risk.hits(path, group['test_inputs']):
                    reason = 'test-module'
                elif path in targets:
                    reason, compiled = 'possible-target-reader', path if status != 'D' else ''
                elif ci_risk.hits(path, modules[profile, group['binary']]):
                    continue
                elif ci_risk.hits(path, private[profile, group['owner_package']]):
                    if not ci_risk.hits(path, group['inputs']):
                        continue
                    reason = 'private-production'
                elif reader and consumer == package:
                    reason = 'fixture-reader'
                    if status == 'M' and reader.startswith(str(package_paths[package] / 'tests') + '/'):
                        compiled = reader
                elif consumer == package and path.startswith(str(package_paths[package] / 'tests') + '/'):
                    reason, compiled = 'test-support', path if status != 'D' else ''
                # A library or build-script reader is outside a test executable's rustc dep-info.
                if package != consumer or consumer not in test_only:
                    compiled = ''
                matches.append((path, reason, compiled))
        for path, reason, compiled in sorted(set(matches)):
            event = dict(changed_input=path, side='base' if old else 'head', affected_consumer=consumer,
                         reason=reason, compiled_input=compiled)
            evidence.setdefault(key, []).append(event)
        if matches:
            affected.add(consumer)
    return affected, reverse


def select(root, base, head):
    with checkout(root, head) as current:
        groups = catalog(current)
        try:
            changes = changed_paths(root, base, head)
            had_changes = bool(changes)
            selector = any(path in SELECTOR_FILES for _, path in changes)
            changes = [(s, p) for s, p in changes if not is_docs(p) and p not in SELECTOR_FILES]
            if not changes:
                reason = 'selector-only' if selector else ('docs-only' if had_changes else 'no-changes')
                return selection(False, [], [reason], decisions(groups, {}))
            with checkout(root, base) as previous:
                before, after = metadata(previous), metadata(current)
                roots, _, _ = workspace_graph(current, after)
                old_roots, _, _ = workspace_graph(previous, before)
                cargo_changed = any(p in ('Cargo.toml', 'Cargo.lock') or p.endswith('/Cargo.toml') for _, p in changes)
                seeds = graph_changes(previous, current, old_roots, roots) if cargo_changed else set()
                old_groups = ci_risk.declarations(previous, before, require=False)
                current_targets = {Path(t['src_path']).relative_to(current).as_posix()
                                   for p in after['packages'] if p['id'] in after['workspace_members']
                                   for t in p['targets'] if t['kind'] == ['test']}
                retired = {g['source'] for g in old_groups.values()} - {g['source'] for g in groups.values()}
                if retired & current_targets:
                    raise ValueError(f'test target lost its risk declarations: {sorted(retired & current_targets)}')
                if any(is_global(path) for _, path in changes):
                    raise SelectionError('global-input')
                old_evidence, evidence = {}, {}
                old_affected, _ = analyze_side(previous, base, [(s,p) for s,p in changes if s != 'A'],
                                              before, old_groups, seeds, old_evidence, old=True)
                affected, reverse = analyze_side(current, head, [(s,p) for s,p in changes if s != 'D'],
                                                 after, groups, seeds, evidence, old=False)
                for key, events in old_evidence.items():
                    old_group = old_groups[key]
                    survivors = [key] if key in groups else [k for k, g in groups.items()
                        if g['consumer'] == old_group['consumer'] or g['owner_package'] == old_group['owner_package']]
                    for survivor in survivors:
                        current_events = evidence.setdefault(survivor, [])
                        compiled = {(e['changed_input'], e['compiled_input']) for e in current_events if e['side'] == 'head'}
                        current_events.extend(e if (e['changed_input'],e['compiled_input']) in compiled
                                              else e | {'compiled_input': ''} for e in events)
                packages = package_closure(affected | old_affected.intersection(reverse), reverse).intersection(reverse)
                packages.update(groups[k]['consumer'] for k in evidence if k in groups)
                return selection(False, packages, ['package-change'], decisions(groups, evidence))
        except SelectionError as error:
            paths = [p for _, p in changes if is_global(p)] if error.reason == 'global-input' else []
            if error.path:
                paths.append(error.path)
            evidence = {key: [dict(changed_input=path, side='range', affected_consumer=g['consumer'],
                                   reason=error.reason, compiled_input='') for path in paths]
                        for key, g in groups.items()}
            return selection(True, [], [error.reason], decisions(groups, evidence))


def main():
    base, head = parse_args(sys.argv[1:])
    location = query(['/usr/bin/git', 'rev-parse', '--show-toplevel'], phase='diff')
    if location.returncode:
        raise ValueError('workspace unavailable')
    root = Path(os.fsdecode(location.stdout.rstrip(b'\n'))).resolve()
    try:
        head = git(root, 'rev-parse', '--verify', '--end-of-options', head + '^{commit}').decode().strip()
        base_ref = run(['/usr/bin/git', 'rev-parse', '--verify', '--end-of-options', base + '^{commit}'], cwd=root)
        if base_ref.returncode == 0:
            base = base_ref.stdout.decode().strip()
        result = select(root, base, head)
    except SelectionError as error:
        # An unreadable candidate cannot produce an executable inventory.
        result = selection(True, [], [error.reason], None)
    print(json.dumps(result, separators=(',', ':'), ensure_ascii=False))


if __name__ == '__main__':
    main()
