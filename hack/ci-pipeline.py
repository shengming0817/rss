#!/usr/bin/env python3
"""Canonical selection, archive execution and coverage aggregation behind Make.

ref: cargo-llvm-cov v0.8.7 src/report.rs (nextest archive objects), nextest archive metadata.
"""
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_evidence
import ci_risk

COMPILER = 'binary(/(^trybuild$|_trybuild$|^optional_features$|^feature_matrix$|^consumer$)/)'
GROUPS = {'unit': (), 'consumer': (), 'amqp': ('amqp-integration',), 'kafka': ('kafka-integration',), 'providers': ()}
ROOT = Path.cwd().resolve()
ARTIFACTS = Path(os.environ.get('CI_ARTIFACTS', ROOT / '.local-ci-runs/current')).resolve()


class BatchStartError(OSError):
    """The batch executable never started."""


def run_batch(command, env):
    # nextest and the Rust launcher each forward signals to their own descendants.
    # Keep the foreground group's signal from reaching the batch twice.
    cancelled = None

    def cancel(signum, _frame):
        nonlocal cancelled
        cancelled = cancelled or signum

    previous = {sig: signal.signal(sig, cancel) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        try:
            process = subprocess.Popen(command, env=env, start_new_session=True)
        except OSError as exc:
            raise BatchStartError() from exc
        while cancelled is None:
            try:
                code = process.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                continue
            if cancelled is None:
                return code
        if process.poll() is None:
            try:
                # The Rust launcher drains on TERM/INT when its owning terminal disconnects.
                os.killpg(process.pid, signal.SIGTERM if cancelled == signal.SIGHUP else cancelled)
            except ProcessLookupError:
                pass
            try:
                # Launcher allows 20 s to reap nextest and 30 s for labelled resource cleanup.
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
        raise KeyboardInterrupt(cancelled)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def run(command, *, env=None, capture=False, batch=False):
    started = time.monotonic()
    if batch:
        result = subprocess.CompletedProcess(command, run_batch(command, env))
    else:
        result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE if capture else None)
    code = result.returncode
    print(f'ci: phase={command[0]} operation={command[1] if len(command)>1 else ""} seconds={time.monotonic()-started:.3f} exit={code}', file=sys.stderr)
    if capture and code:
        raise RuntimeError(f'command failed: {command[0]} {command[1]}')
    return result.stdout if capture else code


def semver_module():
    spec = importlib.util.spec_from_file_location('ci_semver', Path(__file__).with_name('ci-semver.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def semver_selection(plan):
    requested = os.environ.get('CI_SEMVER_PACKAGES')
    mode = os.environ.get('CI_SEMVER_MODE', 'affected')
    if mode not in ('affected', 'all', 'compare', 'release'):
        raise ValueError('invalid SemVer mode')
    full = mode in ('all', 'release') or os.environ.get('CI_SEMVER_FULL') == '1'
    if requested is not None and (mode != 'compare' or full):
        raise ValueError('explicit SemVer packages require compare mode without full selection')
    if mode == 'compare' and requested is None:
        raise ValueError('explicit SemVer comparison requires packages')
    if mode == 'release':
        module = semver_module()
        if module.revision(ROOT, plan['base']) == module.revision(ROOT, os.environ.get('CI_HEAD', 'HEAD')):
            raise ValueError('release requires an independent accepted compatibility base')
    return semver_module().select(ROOT, plan['base'], os.environ.get('CI_HEAD', 'HEAD'), plan,
                                  full=full,
                                  requested=requested.split(',') if requested is not None else None,
                                  comparison=mode == 'compare')


def semver(plan):
    selected = semver_selection(plan)
    if 'semver' in plan and selected != plan['semver']:
        raise ValueError('SemVer selection identity mismatch')
    if not selected['selected']:
        print('SemVer: skipped (' + selected['reason'] + ')')
        return 0
    status = semver_module().execute(ROOT, selected, ARTIFACTS / 'semver')
    if status == 130:
        raise KeyboardInterrupt
    return status


def integration_groups():
    # Unit and independent Cargo consumers have distinct execution/cache contracts.
    # Every other partition uses the fixture launcher and the remote integration matrix.
    return [group for group in GROUPS if group not in ('unit', 'consumer')]


def install_toolchain():
    # ref: rustup src/config.rs ToolchainSection; the repository file is the only pin.
    config = tomllib.loads((ROOT / 'rust-toolchain.toml').read_text())['toolchain']
    command = ['rustup', 'toolchain', 'install', config['channel'], '--profile', config['profile']]
    for component in config['components']:
        command += ['--component', component]
    # Standalone consumer workspaces are outside the repository override directory.
    return run(command) or run(['rustup', 'default', config['channel']])


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
    temporary.replace(path)


def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def selection(recipe=None):
    head = run(['/usr/bin/git', 'rev-parse', '--verify', '--end-of-options',
                os.environ.get('CI_HEAD', 'HEAD') + '^{commit}'], capture=True).strip()
    if head != run(['/usr/bin/git', 'rev-parse', 'HEAD'], capture=True).strip():
        raise ValueError('CI_HEAD differs from candidate checkout')
    base = os.environ.get('CI_BASE', 'origin/develop')
    base_result = subprocess.run(['/usr/bin/git', 'rev-parse', '--verify', '--end-of-options', base + '^{commit}'],
                                 capture_output=True, text=True)
    if base_result.returncode == 0:
        base = base_result.stdout.strip()
    impact = json.loads(run(['python3', 'hack/ci-impact.py', '--base', base, '--head', head], capture=True))
    if (not isinstance(impact, dict) or set(impact) != {'full', 'packages', 'reasons', 'risk_groups'}
            or type(impact['full']) is not bool or not isinstance(impact['risk_groups'], list)
            or ci_risk.names(impact['packages'], r'[\w-]+') != impact['packages']
            or not isinstance(impact['reasons'], list) or (impact['full'] and impact['packages'])):
        raise ValueError('invalid impact contract or unavailable candidate risk declarations')
    requested = os.environ.get('CI_FILTER', 'all()').strip()
    scope = explicit_targets(requested)
    deep = os.environ.get('CI_FULL') == '1'
    full = deep or impact['full'] or requested != 'all()'
    measurement = None
    if recipe:
        measurement = json.loads(recipe)
        if (requested == 'all()' or not isinstance(measurement, dict)
                or not all(measurement.get(key) and str(measurement[key]).strip()
                           and not isinstance(measurement[key], bool)
                           for key in ('baseline', 'load', 'configuration'))):
            raise ValueError('measurement requires an explicit filter, baseline, load and configuration')
        json.dumps(measurement, allow_nan=False)
    for group in impact['risk_groups']:
        role = group['role']
        if scope is not None and (group['consumer'], group['binary']) not in scope:
            reason = 'outside-explicit-target'
        elif role == 'child':
            reason = 'parent-only'
        elif role == 'measurement':
            reason = 'explicit-measurement' if measurement else 'measurement-not-requested'
        elif requested != 'all()':
            reason = 'explicit-filter'
        elif impact['full']:
            reason = 'unknown-impact'
        elif role == 'regular' and deep:
            reason = 'regular-full'
        else:
            reason = group['reason']
        group['reason'] = reason
        group['selected'] = reason not in ('parent-only', 'measurement-not-requested', 'no-related-input', 'outside-explicit-target')
    return impact | {'full': full, 'packages': [] if full else impact['packages'], 'format': 'risk-inventory-2',
                     'requested': requested, 'explicit_targets': [list(t) for t in sorted(scope)] if scope is not None else None,
                     'measurement': measurement, 'coverage': full and requested == 'all()',
                     'deep': deep, 'sha': head, 'base': base}


def packages(plan):
    return ['--workspace'] if plan['full'] else [v for p in plan['packages'] for v in ('-p', p)]


def active(plan):
    return plan['full'] or bool(plan['packages'])


def coverage_env(env):
    raw = run(['cargo', 'llvm-cov', 'show-env', '--sh'], env=env, capture=True)
    for line in raw.splitlines():
        words = shlex.split(line)
        if len(words) != 2 or words[0] != 'export' or '=' not in words[1]:
            raise ValueError('invalid cargo-llvm-cov environment')
        key, value = words[1].split('=', 1)
        env[key] = value
    return env


def metadata_args(extracted):
    meta = extracted / 'target/nextest'
    return ['--binaries-metadata', str(meta / 'binaries-metadata.json'), '--cargo-metadata', str(meta / 'cargo-metadata.json'), '--workspace-remap', str(ROOT), '--target-dir-remap', str(extracted / 'target')]


def inventory(arguments, expression='all()', *, env=None):
    data = json.loads(run(['cargo', 'nextest', 'list', '--ignore-default-filter', '--run-ignored', 'all', *arguments,
                           '-E', expression, '--message-format', 'json'], env=env, capture=True))
    return {(suite['package-name'], binary, name): test['ignored']
            for binary, suite in data['rust-suites'].items()
            for name, test in suite.get('testcases', {}).items() if test['filter-match']['status'] == 'matches'}


def compiled_sources(message):
    """rustc writes one phony make target for every source used to build this executable."""
    try:
        rules = Path(message['executable']).with_suffix('.d').read_text().splitlines()
        sources = {(ROOT / re.sub(r'\\(.)', r'\1', line[:-1])).resolve()
                   for line in rules if line.endswith(':') and not line.startswith('#')}
        if Path(message['target']['src_path']).resolve() in sources:
            return {p.relative_to(ROOT).as_posix() for p in sources if p.is_relative_to(ROOT)}
    except (OSError, ValueError, RuntimeError):
        pass
    return set()


def explicit_targets(expression):
    # These positive conjunctions have a provable Cargo upper bound before compiling.
    # Leave every other nextest expression intact for discovery against the actual archives.
    match = re.fullmatch(r'(package|binary)\(=([\w-]+)\)(?: (?:and|&) test\((?:=[\w:.-]+|/[^()/]+/)\))?', expression)
    if not match:
        return None
    facts = json.loads(run(['cargo', 'metadata', '--locked', '--no-deps', '--format-version', '1'], capture=True))
    kind, value = match.groups()
    return {(p['name'], t['name']) for p in facts['packages'] if p['id'] in facts['workspace_members']
            for t in p['targets'] if (p['name'] if kind == 'package' else t['name']) == value}


def provider_lane(package):
    return next((g for g, packages in GROUPS.items() if package in packages), 'providers')


def archive_specs(plan):
    """Workspace checks keep their own profile. Each T2 consumer resolves its own Cargo features."""
    groups = plan['risk_groups']
    integrations = {g['consumer'] for g in groups if g['consumer'].endswith('-integration')}
    regular = sorted(set(plan['packages']) - integrations)
    scope = plan.get('explicit_targets')
    if scope is not None:
        scope = {tuple(t) for t in scope}
    if scope is not None:
        declared = {(g['consumer'], g['binary']) for g in groups}
        regular = sorted({p for p, _ in scope - declared if p not in integrations})
    if regular or (plan['full'] and scope is None):
        args = (['--workspace'] + [v for p in sorted(integrations) for v in ('--exclude', p)] if plan['full'] and scope is None
                else [v for p in regular for v in ('-p', p)])
        yield 'workspace', ['--all-features', *args], []
    profiles = {}
    for group in groups:
        profile = (group['consumer'], tuple(ci_risk.feature_args(group)))
        profiles.setdefault(profile, []).append(group)
    # Equivalent Cargo requests (e.g. a default feature also requested explicitly)
    # prove the same profile. Resolve only consumers that declare multiple variants.
    variants = {}
    for (package, flags), members in sorted(profiles.items()):
        closure = ''
        if sum(p == package for p, _ in profiles) > 1:
            closure = run(['cargo', 'tree', '--locked', '-p', package, *flags, '--prefix', 'none',
                           '--format', '{p}|{f}'], capture=True)
        representative, merged = variants.setdefault((package, closure), (flags, []))
        merged.extend(members)
    for i, ((package, _), (flags, members)) in enumerate(variants.items()):
        binaries = sorted({g['binary'] for g in members if g['selected'] and
                           (scope is None or (package, g['binary']) in scope)})
        if binaries:
            built = [g for g in members if g['binary'] in binaries]
            targets = [v for b in binaries for v in ('--test', b)]
            all_declared = {g['binary'] for g in groups if g['consumer'] == package}
            if package.endswith('-integration') and set(binaries) == all_declared and scope is None:
                # Include Cargo lib/bin harnesses too: unowned entries must surface in discovery.
                targets = ['--tests']
            yield f'{provider_lane(package)}-risk-{i}', ['-p', package, *flags, *targets], built


def risk_ref(group):
    # The containing archive already identifies the actual consumer and feature profile.
    return (group['owner_package'], group['id'])


def archived_tests(plan, members, args, dep_info, available, decisions, *, env=None, known_sources=None):
    permitted = available if plan['requested'] == 'all()' else inventory(args, plan['requested'], env=env)
    targets = {(g['consumer'], g['binary']) for g in plan['risk_groups']}
    rows, matched = [], set()
    for (package, binary, name), ignored in sorted(available.items()):
        target = binary.removeprefix(package + '::')
        entry = (package, binary, name)
        if not members:
            if (package, target) in targets or ignored or entry not in permitted:
                continue
            if package.endswith('-integration'):
                raise ValueError(f'undeclared integration target: {binary}')
            rows.append(dict(package=package, binary=binary, name=name, risks=[], role='regular', brokers=[],
                             owns_containers=False, ignored=False))
            continue
        owners = [g for g in members if g['binary'] == target and ci_risk.member(name, g)]
        if not owners or len({g['role'] for g in owners}) != 1:
            raise ValueError(f'unowned test or conflicting roles: {binary} {name}')
        selected = []
        for g in owners:
            if not g['selected'] or g['role'] == 'child' or (ignored and g['role'] not in ('measurement', 'scale')):
                continue
            matched.add((risk_ref(g), g['binary'], g['namespace']))
            if entry in permitted:
                selected.append(g)
        if selected:
            rows.append(dict(package=package, binary=binary, name=name, risks=sorted({risk_ref(g) for g in selected}),
                             role=owners[0]['role'], owns_containers=any(g['owns_containers'] for g in owners),
                             ignored=ignored, brokers=sorted({b for g in owners for b in g['brokers']})))
    for g in members:
        if g['selected'] and (risk_ref(g), g['binary'], g['namespace']) not in matched:
            raise ValueError(f"selected risk group {g['id']} has zero runnable entries")
    # Narrow only when every requested reader was found in the candidate's compiled binaries.
    readers = {e['compiled_input'] for g in members for e in g['triggers'] if e['compiled_input']}
    known = readers <= (set().union(*dep_info.values()) if known_sources is None else known_sources)
    include = set()
    for group in members:
        if not group['selected']:
            continue
        sources = dep_info.get(group['binary'], set())
        if (known and group['reason'] == 'input-match' and sources and group['triggers'] and
                all(e['compiled_input'] and e['compiled_input'] not in sources for e in group['triggers'])):
            reason = 'not-a-compiled-reader'
        elif any(risk_ref(group) in row['risks'] for row in rows):
            reason = 'runnable'
            include.add(risk_ref(group))
        else:
            reason = 'outside-explicit-filter'
        decisions.append(dict(owner_package=group['owner_package'], id=group['id'], binary=group['binary'], reason=reason))
    if members:
        for row in rows:
            row['risks'] = [key for key in row['risks'] if key in include]
        rows = [row for row in rows if row['risks']]
    return rows


def exact_filter(rows, available):
    """Use complete binary IDs when possible, keeping large unit runs below argv limits."""
    selected = {}
    for row in rows:
        selected.setdefault(row['binary'], set()).add(row['name'])
    expressions = []
    for binary, names in sorted(selected.items()):
        expr = f'binary_id(={binary})'
        if names != available[binary]:
            escaped = '|'.join(re.escape(n).replace('/', r'\/') for n in sorted(names))
            expr = f'({expr} and test(/^(?:{escaped})$/))'
        expressions.append(expr)
    return ' or '.join(expressions)


def generated_output(path):
    if not path.is_relative_to(ARTIFACTS):
        return False
    name = path.relative_to(ARTIFACTS).as_posix()
    if name in ('plan.json', 'measurement.json', 'semver/result.json', 'build/manifest.json', 'build/rss-test-launcher'):
        return True
    return bool(re.fullmatch(r'build/(?:workspace|(?:amqp|kafka|providers)-risk-\d+)\.tar\.zst|'
                             r'build/(?:objects/[^/]+|profiles/[^/]+\.profraw)|'
                             r'results/[^/]+/(?:result\.json|fixture-summary\.json|fixture-metrics/\d+\.incomplete|fixture-metrics/\d+/[^/]+\.jsonl|'
                             r'profiles/\d+/[^/]+\.profraw)|coverage/.+', name))


def verify_source(plan):
    status = run(['/usr/bin/git', 'status', '--porcelain=v1', '-z', '--untracked-files=all'], capture=True)
    dirty = any(not (entry.startswith('?? ') and generated_output(ROOT / entry[3:]))
                for entry in status.split('\0') if entry)
    if dirty or run(['/usr/bin/git', 'rev-parse', 'HEAD'], capture=True).strip() != plan['sha']:
        raise ValueError('archive build requires the clean candidate checkout')
    if ARTIFACTS.is_relative_to(ROOT) and run(
            ['/usr/bin/git', 'ls-files', '--', ':(literal)' + str(ARTIFACTS.relative_to(ROOT))],
            capture=True).strip():
        raise ValueError('CI_ARTIFACTS must be a dedicated output directory')


def build(plan):
    verify_source(plan)
    bundle = ARTIFACTS / 'build'
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True)
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / ('ci-coverage' if plan['coverage'] else 'ci-tests')
    cargo_home = ROOT / (os.environ.get('CARGO_HOME') or Path.home() / '.cargo')
    env = os.environ | {'CARGO_TARGET_DIR': str(target), 'CARGO_HOME': str(cargo_home)}
    env.pop('CI_MEASUREMENT', None)
    if plan['coverage']:
        env = coverage_env(env)
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob('*.profraw'):
        old.unlink()
    groups = {g: [] for g in GROUPS}
    archives, supplemental = {}, {}
    built_archives = []
    consumer_sources = {}
    for key, flags, members in archive_specs(plan):
        archive = bundle / f'{key}.tar.zst'
        archive_profile = ['-P', 'risk'] if members else []
        output = run(['cargo', 'nextest', 'archive', '--locked', *flags, *archive_profile, '--cargo-message-format', 'json',
                      '--archive-file', str(archive)], env=env, capture=True)
        deps, features, built_owners = {}, {}, set()
        for line in output.splitlines():
            msg = json.loads(line)
            if msg.get('reason') != 'compiler-artifact':
                continue
            path = Path(msg['manifest_path'])
            if not path.is_relative_to(ROOT):
                continue
            manifest_path = str(path.relative_to(ROOT))
            if manifest_path not in features:
                built_owners.add(tomllib.loads(path.read_text())['package']['name'])
            features.setdefault(manifest_path, set()).add(tuple(sorted(msg['features'])))
            kind = msg['target']['kind']
            if kind == ['test'] and msg.get('executable'):
                deps[msg['target']['name']] = compiled_sources(msg)
            if plan['coverage'] and kind == ['proc-macro'] and not msg['profile']['test']:
                for name in msg['filenames']:
                    dest = Path('objects') / Path(name).name
                    (bundle / dest).parent.mkdir(exist_ok=True)
                    shutil.copy2(name, bundle / dest)
                    supplemental[str(dest)] = sha(bundle / dest)
        for group in members:
            if group['selected'] and group['owner_package'] not in built_owners:
                raise ValueError(f"{group['id']}: owner missing from actual compiled profile")
        built_archives.append((key, archive, flags, members, deps, features))
        if members:
            consumer_sources.setdefault(members[0]['consumer'], set()).update(set().union(*deps.values()))
    # Compare readers across this consumer's independently compiled profiles.
    for key, archive, flags, members, deps, features in built_archives:
        with tempfile.TemporaryDirectory(dir=ARTIFACTS) as directory:
            extracted = Path(directory)
            run(['cargo', 'nextest', 'list', '--archive-file', str(archive), '--extract-to', str(extracted),
                 '--workspace-remap', str(ROOT), '--list-type', 'binaries-only', '--message-format', 'json'], env=env, capture=True)
            args = metadata_args(extracted)
            identity = json.loads((extracted / 'target/nextest/binaries-metadata.json').read_text())['rust-build-meta']
            # Listing runs instrumented test binaries. Discovery counters are temporary,
            # separate from both compilation and the actual per-batch coverage evidence.
            listing_env = env | {'LLVM_PROFILE_FILE': str(extracted / 'list-%p-%m.profraw')}
            available = inventory(args, env=listing_env)
            decisions = []
            rows = archived_tests(plan, members, args, deps, available, decisions, env=listing_env,
                                  known_sources=consumer_sources.get(members[0]['consumer']) if members else None)
            all_names = {}
            for _, binary, name in available:
                all_names.setdefault(binary, set()).add(name)
            consumer = inventory(args, COMPILER, env=listing_env) if not members else {}
            partitions = {}
            for row in rows:
                package = row['package']
                if members:
                    lane = provider_lane(package)
                else:
                    lane = 'consumer' if (package, row['binary'], row['name']) in consumer else 'unit'
                brokers = tuple(row['brokers'])
                launcher = bool(brokers or row['owns_containers'])
                partition = (lane, row['role'], row['ignored'], brokers, launcher)
                partitions.setdefault(partition, []).append(row)
            for (lane, role, ignored, brokers, launcher), entries in partitions.items():
                groups[lane].append(dict(archive=key, tests=entries, expression=exact_filter(entries, all_names),
                                         role=role, ignored=ignored, brokers=list(brokers), launcher=launcher))
            archives[key] = dict(digest=sha(archive), cargo_args=flags, platforms=identity['platforms'], decisions=decisions,
                                 features={k: sorted(v) for k,v in sorted(features.items())})
    if plan.get('measurement') and not any(batch['role'] == 'measurement'
                                           for batches in groups.values() for batch in batches):
        raise ValueError('CI_MEASUREMENT matched no runnable measurement entries')
    if plan['requested'] != 'all()' and not any(groups.values()):
        raise ValueError('explicit CI_FILTER matched no runnable tests')
    launcher = None
    if any(batch['launcher'] for batches in groups.values() for batch in batches):
        if run(['cargo', 'build', '--locked', '-p', 'testkit', '--features', 'containers', '--bin', 'rss-test-launcher'], env=env):
            raise ValueError('fixture launcher build failed')
        shutil.copy2(target / 'debug/rss-test-launcher', bundle / 'rss-test-launcher')
        launcher = sha(bundle / 'rss-test-launcher')
    if plan['coverage']:
        for source in target.glob('*.profraw'):
            dest = Path('profiles') / source.name
            (bundle / dest).parent.mkdir(exist_ok=True)
            shutil.copyfile(source, bundle / dest)
            supplemental[str(dest)] = sha(bundle / dest)
    manifest = dict(plan=plan, toolchain=run(['rustc', '-Vv'], capture=True), cargo_home=str(cargo_home),
                    archives=archives, groups=groups, supplemental=supplemental, launcher=launcher)
    verify_source(plan)
    write(bundle / 'manifest.json', manifest)
    print('ci: selected entries', {g: sum(len(b['tests']) for b in batches) for g,batches in groups.items()})
    return 0


def load_build(plan, snapshot, group=None):
    bundle = ARTIFACTS / 'build'
    encoded = (bundle / 'manifest.json').read_bytes()
    manifest = json.loads(encoded)
    cargo_home = manifest.get('cargo_home')
    if not isinstance(cargo_home, str) or '\0' in cargo_home or not Path(cargo_home).is_absolute():
        raise ValueError('invalid build cargo home')
    if (plan.get('format') != 'risk-inventory-2' or manifest['plan'] != plan or
            manifest['toolchain'] != run(['rustc', '-Vv'], capture=True)):
        raise ValueError('build identity mismatch')
    keys = manifest['archives'] if group is None else {b['archive'] for b in manifest['groups'][group]}
    if any(not re.fullmatch(r'workspace|(?:amqp|kafka|providers)-risk-\d+', k) for k in keys):
        raise ValueError('invalid archive identity')
    files = {f'{k}.tar.zst': manifest['archives'][k]['digest'] for k in keys}
    if manifest['launcher'] and (group is None or any(b['launcher'] for b in manifest['groups'][group])):
        files['rss-test-launcher'] = manifest['launcher']
    for name, digest in manifest['supplemental'].items():
        path = Path(name)
        if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] not in ('objects', 'profiles'):
            raise ValueError('corrupt supplemental coverage artifact')
        if group is None:
            files[name] = digest
    for name, digest in files.items():
        pinned = snapshot / name
        pinned.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(bundle / name, pinned)
        if sha(pinned) != digest:
            raise ValueError(f'corrupt build artifact: {name}')
    return manifest, hashlib.sha256(encoded).hexdigest()


def execute(plan, group):
    with tempfile.TemporaryDirectory(dir=ARTIFACTS) as directory:
        bundle = Path(directory)
        return run_group(group, bundle, *load_build(plan, bundle, group))


def run_group(group, bundle, manifest, manifest_digest):
    output = ARTIFACTS / 'results' / group
    if output.exists():
        shutil.rmtree(output)
    profiles = output / 'profiles'
    profiles.mkdir(parents=True)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(('__CARGO_LLVM_COV', 'CARGO_LLVM_COV')) or key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS'):
            env.pop(key)
    for key in ('RSS_TEST_FIXTURES', 'RSS_TEST_LAUNCH_RESULT', 'RSS_TEST_METRICS_DIR', 'RSS_TEST_RUN_ID'):
        env.pop(key, None)
    env.pop('CI_MEASUREMENT', None)
    env.pop('RSS_MEASUREMENT_REVISION', None)
    start = time.monotonic()
    batches = manifest['groups'][group]
    outcomes = [dict(archive=b['archive'], role=b['role'], exit=None, fixture=None, profiles={},
                     entries=ci_evidence.planned_entries(b)) for b in batches]
    code, error, phase = 0, None, 'test-run'
    interrupted = None
    try:
        if batches and group == 'consumer':
            phase = 'fetch'
            code = run(['cargo', 'fetch', '--locked'], env=env)
            if code:
                error = 'fetch'
        for i, batch in enumerate(batches):
            if error:
                break
            phase = 'test-run'
            batch_profiles = profiles / str(i)
            batch_profiles.mkdir()
            # The launcher and nextest's internal discovery run outside the test wrapper.
            env['LLVM_PROFILE_FILE'] = str(bundle / 'auxiliary-%p-%m.profraw')
            env['RSS_TEST_PROFILE_FILE'] = str(batch_profiles / '%p-%m.profraw')
            outcome = outcomes[i]
            # A private path per invocation prevents stale or concurrent reports from satisfying this batch.
            report = bundle / f'junit-{i}.xml'
            config = bundle / f'report-{i}.toml'
            config.write_text('[profile.default.junit]\npath = ' + json.dumps(str(report), ensure_ascii=False)
                              + '\nstore-success-output = false\nstore-failure-output = false\n')
            command = ['cargo', 'nextest', 'run', '--ignore-default-filter', '--archive-file',
                       str(bundle / (batch['archive'] + '.tar.zst')), '--workspace-remap', str(ROOT),
                       '--tool-config-file', f'rss:{config}', '-E', batch['expression'], '--no-fail-fast', '--no-tests', 'fail']
            if manifest['plan']['coverage']:
                command += ['-P', 'rss-coverage']
            if batch['ignored']:
                command += ['--run-ignored', 'only']
            if group != 'unit':
                command += ['--test-threads', '1']
            receipt = bundle / f'fixture-{i}.json'
            batch_env = env.copy()
            if batch['launcher']:
                phase = 'launcher-setup'
                batch_env.update(RSS_TEST_RUN_ID=f'rss-{uuid.uuid4().hex}', RSS_TEST_LAUNCH_RESULT=str(receipt),
                                 RSS_TEST_METRICS_DIR=str(output / 'fixture-metrics' / str(i)))
                launcher = bundle / 'rss-test-launcher'
                launcher.chmod(0o755)
                command = [str(launcher), *batch['brokers'], '--', *command]
            if batch['role'] == 'measurement':
                batch_env['CI_MEASUREMENT'] = json.dumps(manifest['plan']['measurement'], allow_nan=False)
                batch_env['RSS_MEASUREMENT_REVISION'] = manifest['plan']['sha']
                if batch['launcher']:
                    outcome['fixture_run_id'] = batch_env['RSS_TEST_RUN_ID']
            if not batch['launcher']:
                # Testkit rejects an empty run label before starting a container or creating a bridge.
                batch_env['RSS_TEST_RUN_ID'] = ''
            try:
                outcome['exit'] = run(command, env=batch_env, batch=True)
            except BatchStartError:
                phase = 'batch-start'
                raise
            except (KeyboardInterrupt, OSError):
                ci_evidence.reconcile(batch, outcome, receipt, report)
                raise
            ci_evidence.reconcile(batch, outcome, receipt, report)
            if not ci_evidence.batch_passed(batch, outcome):
                code = outcome['exit'] or code or 2
    except KeyboardInterrupt as exc:
        code, error, interrupted = None, 'cancelled', exc
    except (OSError, ValueError):
        code, error = None, phase
    profile_error = False
    for i, outcome in enumerate(outcomes):
        try:
            outcome['profiles'] = {p.name: sha(p) for p in (profiles / str(i)).glob('*.profraw')}
        except OSError:
            profile_error = True
    write(output / 'result.json', dict(group=group, manifest=manifest_digest, exit=code, execution_error=error,
          cancel_signal=signal.Signals(interrupted.args[0]).name if interrupted and interrupted.args else None,
          batches=outcomes, profile_error=profile_error, seconds=time.monotonic()-start))
    for i, outcome in enumerate(outcomes):
        for field in ('receipt_error', 'junit_error'):
            if problem := outcome.get(field):
                print(f"ci: group={group} batch={i} archive={outcome['archive']} role={outcome['role']} "
                      f"{field}={problem}; see {output / 'result.json'}", file=sys.stderr)
    if interrupted is not None:
        raise interrupted
    fixture_summary(output, [i for i, batch in enumerate(batches) if batch['launcher']])
    return 2 if (error and code is None) or profile_error else code


def fixture_totals(folder):
    totals = {}
    complete = True
    records = 0
    try:
        complete = not folder.with_suffix('.incomplete').exists()
        files = sorted(folder.iterdir())
        for path in files:
            try:
                if path.suffix != '.jsonl' or not path.is_file():
                    raise ValueError('invalid metric file')
                raw = path.read_text()
                if not raw or not raw.endswith('\n'):
                    raise ValueError('truncated metrics')
                for line in raw.splitlines():
                    item = json.loads(line)
                    if not isinstance(item, dict): raise ValueError('invalid record')
                    if set(item) != {'provider', 'phase', 'outcome', 'seconds', 'starts', 'attempts'}:
                        raise ValueError('invalid fields')
                    if not all(type(item[k]) is str and item[k] and re.fullmatch(r'[A-Za-z0-9_./:-]+', item[k])
                               for k in ('provider', 'phase', 'outcome')):
                        raise ValueError('invalid labels')
                    if item['phase'] not in ('image', 'start-ready', 'network-attach', 'cleanup') or item['outcome'] not in ('success', 'error', 'cancelled'):
                        raise ValueError('invalid metric kind')
                    if type(item['seconds']) not in (int, float) or not math.isfinite(item['seconds']) or item['seconds'] < 0:
                        raise ValueError('invalid duration')
                    if any(type(item[k]) is not int or item[k] < 0 for k in ('starts', 'attempts')) or item['starts'] > item['attempts']:
                        raise ValueError('invalid count')
                    key = (item['provider'], item['phase'], item['outcome'])
                    total = totals.setdefault(key, {'seconds': 0, 'starts': 0, 'attempts': 0})
                    updated = {k: total[k] + item[k] for k in total}
                    if not math.isfinite(updated['seconds']): raise ValueError('duration overflow')
                    total.update(updated)
                    records += 1
            except (OSError, ValueError, TypeError, OverflowError):
                complete = False
    except OSError:
        complete = False
    return dict(complete=bool(complete and records), records=records, totals=totals)


def fixture_summary(output, batch_indices):
    """Optional diagnostics only; never change the already persisted verdict."""
    totals, batches = {}, []
    for i in batch_indices:
        metrics = fixture_totals(output / 'fixture-metrics' / str(i))
        batches.append(dict(batch=i, complete=metrics['complete'], records=metrics['records']))
        for key, row in metrics['totals'].items():
            target = totals.setdefault(key, {'seconds': 0, 'starts': 0, 'attempts': 0})
            for field, number in row.items():
                target[field] += number
    status = 'not-applicable'
    if batches:
        status = 'complete' if all(b['complete'] for b in batches) else 'incomplete'
    value = {'status': status, 'batches': batches, 'records': sum(b['records'] for b in batches),
             'totals': [dict(zip(('provider', 'phase', 'outcome'), key)) | row for key, row in sorted(totals.items())]}
    try:
        write(output / 'fixture-summary.json', value)
        summary = f'Fixture metrics ({status}): ' + json.dumps(value, allow_nan=False)
        print(summary)
        if os.environ.get('GITHUB_STEP_SUMMARY'):
            with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as stream:
                stream.write(summary + '\n')
    except (OSError, ValueError, OverflowError):
        print('::warning::fixture diagnostic output unavailable', file=sys.stderr)
    if status == 'incomplete':
        print('::warning::fixture metrics incomplete; raw files retained', file=sys.stderr)


def coverage(plan):
    if not plan['coverage']:
        print('ci: affected selection; workspace coverage gate is not applicable')
        return 0
    with tempfile.TemporaryDirectory(dir=ARTIFACTS) as directory:
        bundle = Path(directory)
        return coverage_report(bundle, *load_build(plan, bundle))


def coverage_report(bundle, manifest, manifest_digest):
    target = ARTIFACTS / 'coverage'
    if target.exists():
        shutil.rmtree(target)
    target.mkdir()
    for key in manifest['archives']:
        if run(['tar', '-xf', str(bundle / (key + '.tar.zst')), '-C', str(target)]):
            raise ValueError('coverage object extraction failed')
    for name in manifest['supplemental']:
        path = Path(name)
        destination = target / 'target/debug/deps' / path.name if path.parts[0] == 'objects' else target / f'build-{path.name}'
        shutil.copy2(bundle / path, destination)
        if path.parts[0] == 'objects': destination.chmod(0o755)
    status = 0
    for group, chosen in manifest['groups'].items():
        folder = ARTIFACTS / 'results' / group
        try:
            result = json.loads((folder / 'result.json').read_text())
            if (not isinstance(result, dict) or type(result.get('exit')) is not int or
                    not isinstance(result.get('batches'), list) or type(result.get('profile_error')) is not bool
                    or result.get('execution_error') not in (None, 'test-run', 'fetch', 'launcher-setup')):
                raise ValueError('invalid test result schema')
            if result['group'] != group or result['manifest'] != manifest_digest:
                raise ValueError('test result identity mismatch')
            if result['exit'] != 0 or result['execution_error'] is not None or result['profile_error']:
                status = 1
            for i, (batch, outcome) in enumerate(zip(chosen, result['batches'], strict=True)):
                if (not isinstance(outcome, dict) or outcome.get('archive') != batch['archive'] or
                        type(outcome.get('exit')) is not int):
                    raise ValueError('missing archive batch')
                if not ci_evidence.batch_passed(batch, outcome):
                    status = 1
                digests = outcome.get('profiles')
                if not isinstance(digests, dict) or (batch['tests'] and not digests):
                    raise ValueError('missing required raw profiles for archive ' + batch['archive'])
                for name, digest in digests.items():
                    if (Path(name).name != name or not name.endswith('.profraw') or
                            not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
                        raise ValueError('invalid batch profile')
                    source = folder / 'profiles' / str(i) / name
                    if sha(source) != digest:
                        raise ValueError('corrupt raw profile')
                    shutil.copyfile(source, target / f'{group}-{i}-{name}')
        except (OSError, ValueError, KeyError) as error:
            print(f'ci: coverage group={group}: {error}', file=sys.stderr)
            status = 1
    # report uses original archived objects and never builds or executes tests.
    # ref: cargo-llvm-cov v0.8.7 src/report.rs::ignore_filename_regex uses CARGO_HOME
    # to exclude registry/git sources. Match the original objects, not this runner's cache.
    env = os.environ | {'CARGO_HOME': manifest['cargo_home'], 'CARGO_TARGET_DIR': str(target),
                        'CARGO_LLVM_COV_TARGET_DIR': str(target), 'CARGO_LLVM_COV_BUILD_DIR': str(target)}
    code = run(['cargo', 'llvm-cov', 'report', '--locked', '--nextest-archive-file', str(bundle / 'workspace.tar.zst'), '--failure-mode', 'any', '--fail-under-lines', '80', '--lcov', '--output-path', str(target / 'lcov.info')], env=env)
    return code or status


def checks(plan):
    status = run(['python3', '-m', 'unittest', 'discover', '-s', 'hack/tests', '-p', 'test_ci_*.py'])
    if active(plan):
        status = run(['make', '--no-print-directory', '_ci-checks', 'CI_PACKAGES=' + ' '.join(packages(plan)), f'CI_FULL={int(plan["deep"])}', f'CI_BASE={plan["base"]}']) or status
    return status


def docs(plan):
    if not active(plan):
        return 0
    # Cargo metadata owns target eligibility; integration-only packages have no doctests.
    # ref: rust-lang/cargo src/cargo/ops/cargo_test.rs@rust-1.96.0 (run_doc_tests)
    facts = json.loads(run(['cargo', 'metadata', '--locked', '--no-deps', '--all-features', '--format-version', '1'], capture=True))
    members = {p['name']: p for p in facts['packages'] if p['id'] in facts['workspace_members']}
    selected = set(members) if plan['full'] else set(plan['packages'])
    if not selected.issubset(members):
        raise ValueError('doctest selection contains unknown workspace packages')
    eligible = sorted(name for name in selected if any(t['doctest'] for t in members[name]['targets']))
    if not eligible:
        print('ci: doctests skipped (selected packages have no enabled doctest targets)')
        return 0
    arguments = [arg for name in eligible for arg in ('-p', name)]
    return run(['cargo', 'test', '--doc', '--locked', '--all-features', *arguments, '--no-fail-fast'])


def attempt(operation, *args):
    try:
        return operation(*args)
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(f'ci: {operation.__name__}: {error}', file=sys.stderr)
        return 2


def main():
    part = os.environ.get('CI_PART', 'all')
    if part not in ('all', 'select', 'checks', 'build', 'docs', 'tests', 'coverage', 'semver', *GROUPS):
        raise ValueError('invalid CI_PART')
    recipe = os.environ.pop('CI_MEASUREMENT', None)
    # GNU Make re-exports command-line assignments to nested Make invocations.
    # Preserve other overrides (including their escaped spaces) and jobserver flags.
    for key in ('MAKEFLAGS', 'GNUMAKEFLAGS', 'MAKEOVERRIDES'):
        if 'CI_MEASUREMENT=' in os.environ.get(key, ''):
            os.environ[key] = re.sub(r'(?:\\.|[^\s\\])+',
                                     lambda m: '' if m[0].startswith('CI_MEASUREMENT=') else m[0], os.environ[key])
    plan_path = Path(os.environ['CI_PLAN']) if os.environ.get('CI_PLAN') else None
    plan = json.loads(plan_path.read_text()) if plan_path else selection(recipe)
    if plan.get('format') != 'risk-inventory-2':
        raise ValueError('invalid plan format; regenerate the plan')
    if plan['sha'] != run(['/usr/bin/git', 'rev-parse', 'HEAD'], capture=True).strip():
        raise ValueError('selection SHA mismatch')
    if part == 'select':
        plan['semver'] = semver_selection(plan)
        write(ARTIFACTS / 'plan.json', plan)
        print('ci: SemVer ' + json.dumps(plan['semver']))
        if os.environ.get('GITHUB_OUTPUT'):
            with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
                out.write(f'active={str(active(plan)).lower()}\ncoverage={str(plan["coverage"]).lower()}\n')
                out.write(f'semver={str(plan["semver"]["selected"]).lower()}\n')
                out.write('integration_groups=' + json.dumps(integration_groups()) + '\n')
        return 0
    if part == 'semver':
        return semver(plan)
    if part == 'checks':
        return checks(plan)
    semver_status = attempt(semver, plan) if part == 'all' else 0
    if not active(plan):
        print('ci: no selected Cargo packages')
        return (checks(plan) or semver_status) if part == 'all' else 0
    if part == 'build': return build(plan)
    if part == 'docs': return docs(plan)
    if part in GROUPS: return execute(plan, part)
    if part == 'coverage': return coverage(plan)
    status = (checks(plan) or semver_status) if part == 'all' else 0
    built = attempt(build, plan)
    status = built or status
    if not built:
        for group in GROUPS:
            status = attempt(execute, plan, group) or status
        status = attempt(coverage, plan) or status
    return (attempt(docs, plan) or status) if part == 'all' else status


if __name__ == '__main__':
    try:
        sys.exit(install_toolchain() if sys.argv[1:] == ['--install-toolchain'] else main())
    except KeyboardInterrupt as exc:
        sys.exit(128 + (exc.args[0] if exc.args else signal.SIGINT))
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(f'ci: {error}', file=sys.stderr)
        sys.exit(2)
