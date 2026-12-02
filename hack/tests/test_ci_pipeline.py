"""Failure boundaries of the archive pipeline, without rebuilding the workspace."""
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('pipeline', Path(__file__).resolve().parents[1] / 'ci-pipeline.py')
pipeline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pipeline)


class PipelineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.addCleanup(patch.stopall)
        patch.object(pipeline, 'ARTIFACTS', self.root).start()
        self.plan = {'format': 'risk-inventory-2', 'requested': 'all()', 'risk_groups': [], 'full': True, 'packages': [], 'reasons': ['explicit-full'], 'deep': True, 'coverage': True, 'sha': 'sha', 'base': 'base'}
        self.bundle = self.root / 'build'
        self.bundle.mkdir()
        (self.bundle / 'workspace.tar.zst').write_bytes(b'archive')
        self.manifest = {'plan': self.plan, 'toolchain': 'rustc', 'cargo_home': str(self.root / 'build-cargo'),
                         'archives': {'workspace': {'digest': pipeline.sha(self.bundle / 'workspace.tar.zst')}},
                         'launcher': None, 'supplemental': {}, 'groups': {g: [dict(expression='all()', tests=[dict(binary='sample', name='test')], archive='workspace', role='regular', ignored=False, launcher=False, brokers=[])] for g in pipeline.GROUPS}}
        pipeline.write(self.bundle / 'manifest.json', self.manifest)

    def test_build_records_the_cargo_home_used_by_compilation(self):
        home = self.root / 'user'
        cases = [(None, home / '.cargo'), ('', home / '.cargo'),
                 ('relative cargo', self.root / 'relative cargo'),
                 (str(self.root / 'absolute cargo'), self.root / 'absolute cargo')]
        for covered in (False, True):
            for configured, expected in cases:
                with self.subTest(coverage=covered, cargo_home=configured):
                    calls = []
                    def run(command, **kwargs):
                        calls.append((command, kwargs.get('env')))
                        if command[:2] == ['/usr/bin/git', 'rev-parse']: return 'sha'
                        if command[:3] == ['cargo', 'nextest', 'archive']:
                            (self.bundle / 'workspace.tar.zst').write_bytes(b'archive')
                        if '--extract-to' in command:
                            meta = Path(command[command.index('--extract-to') + 1]) / 'target/nextest/binaries-metadata.json'
                            pipeline.write(meta, {'rust-build-meta': {'platforms': {}}})
                        return '' if kwargs.get('capture') else 0
                    env = {'CARGO_TARGET_DIR': str(self.root / 'target')}
                    if configured is not None: env['CARGO_HOME'] = configured
                    with patch.dict(os.environ, env, clear=True), \
                         patch.object(pipeline, 'ROOT', self.root), \
                         patch.object(Path, 'home', return_value=home), \
                         patch.object(pipeline, 'run', run), \
                         patch.object(pipeline, 'inventory', return_value={}) as discovery:
                        self.assertEqual(pipeline.build(self.plan | {
                            'full': False, 'packages': ['sample'], 'coverage': covered}), 0)
                    for call in discovery.call_args_list:
                        self.assertTrue(call.kwargs['env']['LLVM_PROFILE_FILE'].endswith('/list-%p-%m.profraw'))
                    manifest = json.loads((self.bundle / 'manifest.json').read_text())
                    self.assertEqual(manifest['cargo_home'], str(expected))
                    cargo_calls = [env for command, env in calls if command[0] == 'cargo']
                    self.assertTrue(cargo_calls)
                    self.assertTrue(all(env['CARGO_HOME'] == str(expected) for env in cargo_calls))

    def test_report_uses_build_cargo_home_even_when_consumer_home_differs(self):
        self.results()
        report_home = str(self.root / 'report-cargo')
        with patch.dict(os.environ, {'CARGO_HOME': report_home}), \
             patch.object(pipeline, 'run', side_effect=lambda command, **kw: 'rustc' if kw.get('capture') else 0) as run:
            self.assertEqual(pipeline.coverage(self.plan), 0)
            self.assertEqual(os.environ['CARGO_HOME'], report_home)
        report = [call for call in run.call_args_list if call.args[0][:3] == ['cargo', 'llvm-cov', 'report']]
        self.assertEqual(len(report), 1)
        self.assertEqual(report[0].kwargs['env']['CARGO_HOME'], self.manifest['cargo_home'])
        self.assertFalse(Path(self.manifest['cargo_home']).exists())
        # The recorded path also participates in the existing result/manifest binding.
        pipeline.write(self.bundle / 'manifest.json', self.manifest | {'cargo_home': report_home})
        self.assertNotEqual(self.report(), 0)

    def test_pg_fixture_keeps_indirect_and_renamed_test_targets(self):
        package = self.root / 'tests/postgres-integration'
        sources = package / 'tests'
        sources.mkdir(parents=True)
        (package / 'Cargo.toml').write_text(
            '[package]\nname="postgres-integration"\nversion="0.0.0"\nedition="2024"\n'
            '[[test]]\nname="dr_provider"\npath="tests/dr.rs"\n')
        (self.root / 'Cargo.toml').write_text('[workspace]\nmembers=["tests/postgres-integration"]\nresolver="2"\n')
        (self.root / 'tests/shared.rs').write_text('#[test] fn sample() {}\n')
        (sources / 'dr.rs').write_text('include!("../../shared.rs");\n')
        (sources / 'secondary.rs').write_text('#[path="dr.rs"] mod shared;\n')
        (sources / 'unrelated.rs').write_text('#[test] fn other() {}\n')
        output = subprocess.run(['cargo', 'test', '--no-run', '--message-format=json'], cwd=self.root,
                                env=os.environ | {'CARGO_TARGET_DIR': str(self.root / 'target')},
                                check=True, capture_output=True, text=True, timeout=60).stdout
        with patch.object(pipeline, 'ROOT', self.root.resolve()):
            sources_by_target = {m['target']['name']: pipeline.compiled_sources(m)
                                 for m in map(json.loads, output.splitlines())
                                 if m.get('reason') == 'compiler-artifact' and m.get('executable')}
            self.assertEqual({t for t, sources in sources_by_target.items() if 'tests/shared.rs' in sources},
                             {'dr_provider', 'secondary'})

    def test_build_requires_valid_cargo_home_without_legacy_fallback(self):
        missing = dict(self.manifest)
        del missing['cargo_home']
        invalid = [missing] + [self.manifest | {'cargo_home': value}
                              for value in (None, '', 42, [], {}, 'relative', '/bad\0path')]
        for manifest in invalid:
            with self.subTest(cargo_home=manifest.get('cargo_home')), patch.object(pipeline, 'run', return_value='rustc'):
                pipeline.write(self.bundle / 'manifest.json', manifest)
                with self.assertRaisesRegex(ValueError, 'cargo home'):
                    pipeline.load_build(self.plan, self.root / 'snapshot')

    def test_new_group_reaches_remote_matrix_from_selection(self):
        output = self.root / 'github-output'
        with patch.dict(pipeline.GROUPS, {'extra-provider': 'package(=extra-integration)'}), \
             patch.dict(os.environ, {'CI_PART': 'select', 'GITHUB_OUTPUT': str(output)}, clear=True), \
             patch.object(pipeline, 'selection', return_value=self.plan), \
             patch.object(pipeline, 'semver_selection', return_value={'selected': False}), \
             patch.object(pipeline, 'run', return_value='sha'):
            self.assertEqual(pipeline.main(), 0)
        values = dict(line.split('=', 1) for line in output.read_text().splitlines())
        matrix = json.loads(values['integration_groups'])
        self.assertEqual(sorted(matrix + ['unit', 'consumer']), sorted([*pipeline.GROUPS, 'extra-provider']))
        self.assertEqual(len(matrix), len(set(matrix)))

    def test_toolchain_install_follows_changed_repository_file(self):
        (self.root / 'rust-toolchain.toml').write_text(
            '[toolchain]\nchannel="1.99.1"\nprofile="minimal"\ncomponents=["clippy", "llvm-tools-preview"]\n')
        with patch.object(pipeline, 'ROOT', self.root), patch.object(pipeline, 'run', return_value=0) as run:
            self.assertEqual(pipeline.install_toolchain(), 0)
        self.assertEqual(run.call_args_list[0].args[0], ['rustup', 'toolchain', 'install', '1.99.1', '--profile', 'minimal',
                                                '--component', 'clippy', '--component', 'llvm-tools-preview'])
        self.assertEqual(run.call_args_list[1].args[0], ['rustup', 'default', '1.99.1'])

    def junit(self, command, case='<testcase classname="sample" name="test"/>'):
        config = Path(command[command.index('--tool-config-file') + 1].removeprefix('rss:'))
        report = Path(tomllib.loads(config.read_text())['profile']['default']['junit']['path'])
        report.write_text(f'<testsuites><testsuite name="sample">{case}</testsuite></testsuites>')

    def results(self):
        for group in pipeline.GROUPS:
            folder = self.root / 'results' / group
            folder.mkdir(parents=True)
            profile = folder / 'profiles/0/test.profraw'
            profile.parent.mkdir(parents=True)
            profile.write_bytes(b'profile')
            pipeline.write(folder / 'result.json', {'group': group, 'manifest': pipeline.sha(self.bundle / 'manifest.json'),
                'exit': 0, 'execution_error': None, 'profile_error': False, 'batches':[{'archive':'workspace','role':'regular','exit':0,'fixture':None,
                'entries':[dict(binary='sample', name='test', status='passed')],'profiles':{'test.profraw':pipeline.sha(profile)}}]})

    def report(self):
        calls = []
        def run(command, **kwargs):
            calls.append(command)
            return 'rustc' if kwargs.get('capture') else 0
        with patch.object(pipeline, 'run', run):
            status = pipeline.coverage(self.plan)
        self.assertEqual(sum('report' in c for c in calls), 1)
        self.assertFalse(any('build' in c or 'run' in c or 'nextest' in c for c in calls))
        return status

    def test_selector_contract_and_candidate_identity(self):
        with patch.object(pipeline, 'run', side_effect=['other', 'sha']), self.assertRaisesRegex(ValueError, 'CI_HEAD'):
            pipeline.selection()
        with patch.object(pipeline, 'run', side_effect=['sha', 'sha', '{}']), self.assertRaisesRegex(ValueError, 'contract'):
            pipeline.selection()

    def test_full_and_explicit_role_selection(self):
        groups = [dict(role=role, reason='no-related-input') for role in ['regular','scale','child','measurement']]
        impact = dict(full=False, packages=[], reasons=['no-changes'], risk_groups=groups)
        for requested, fallback, expected in [('all()', False, [True, False, False, False]),
                                              ('all()', True, [True, True, False, False]),
                                              ('test(sample)', False, [True, True, False, False])]:
            with patch.dict(os.environ, dict(CI_FULL='1', CI_FILTER=requested)), patch.object(
                    pipeline, 'run', side_effect=['sha','sha',json.dumps(impact | {'full': fallback})]):
                plan = pipeline.selection()
                self.assertEqual([g['selected'] for g in plan['risk_groups']], expected)
                self.assertEqual(plan['coverage'], requested == 'all()')

    def test_measurement_requires_explicit_filter_and_complete_recipe(self):
        impact = dict(full=False, packages=[], reasons=[], risk_groups=[])
        recipe = dict(baseline='v1', load=64, configuration='warm')
        for requested, invalid in [('all()', recipe), ('test(sample)', recipe | {'load': None}),
                                   ('test(sample)', recipe | {'baseline': ' '}),
                                   ('test(sample)', recipe | {'configuration': False})]:
            with self.subTest(requested=requested, invalid=invalid), patch.dict(os.environ, dict(
                    CI_FILTER=requested, CI_MEASUREMENT=json.dumps(invalid))), patch.object(
                    pipeline, 'run', side_effect=['sha', 'sha', json.dumps(impact)]):
                with self.assertRaisesRegex(ValueError, 'measurement requires'):
                    pipeline.selection(json.dumps(invalid))

    def test_explicit_filter_with_no_matches_fails(self):
        with patch.object(pipeline, 'verify_source'), patch.object(pipeline, 'archive_specs', return_value=[]), self.assertRaisesRegex(ValueError, 'matched no runnable'):
            pipeline.build(self.plan | {'coverage': False, 'requested': 'test(typo)'})

    def test_consumer_prepares_downloads_and_records_fetch_failure(self):
        for fetched in (0, 17):
            calls = []
            def run(command, **kwargs):
                calls.append(command)
                if kwargs.get('capture'): return 'rustc'
                if command[:3] == ['cargo', 'nextest', 'run']:
                    self.assertNotIn('RSS_TEST_LAUNCH_RESULT', kwargs['env'])
                    self.assertNotIn('RSS_TEST_METRICS_DIR', kwargs['env'])
                    self.junit(command)
                return fetched if command[:2] == ['cargo', 'fetch'] else 0
            with self.subTest(fetched=fetched), patch.object(pipeline, 'run', run):
                self.assertEqual(pipeline.execute(self.plan, 'consumer'), fetched)
                fetch = calls.index(['cargo', 'fetch', '--locked'])
                tests = [i for i, c in enumerate(calls) if c[:3] == ['cargo', 'nextest', 'run']]
                self.assertEqual(len(tests), int(fetched == 0))
                if tests: self.assertGreater(tests[0], fetch)
                result = json.loads((self.root / 'results/consumer/result.json').read_text())
                self.assertEqual(result['exit'], fetched)
                metrics = json.loads((self.root/'results/consumer/fixture-summary.json').read_text())
                self.assertEqual(metrics['status'], 'not-applicable')

    def test_fixture_and_entry_failures_are_independent(self):
        archive = self.bundle/'rss-test-launcher'
        archive.write_bytes(b'launcher')
        batch, = self.manifest['groups']['providers']
        batch['launcher'] = True
        self.manifest['launcher'] = pipeline.sha(archive)
        pipeline.write(self.bundle/'manifest.json', self.manifest)
        ready = dict(preparation='ready', child_exit=0, execution_error=None, cleanup='success')
        failed_case = '<testcase classname="sample" name="test"><failure/></testcase>'
        cases = [
            (ready, None, 0, 'unconfirmed'),
            (ready, '<testcase classname="sample" name="test"/>' + failed_case, 0, 'unconfirmed'),
            (ready | {'child_exit':100},
             '<testcase classname="sample" name="test"><error type="execution failure"/></testcase>', 1, 'execution-error'),
            (ready, '<testcase classname="wrong" name="test"/>', 0, 'unconfirmed'),
            (ready, '<testcase classname="sample" name="test"><skipped/></testcase>', 0, 'not-run'),
            (ready | {'cleanup':'failed'}, '<testcase classname="sample" name="test"/>', 1, 'passed'),
            (ready | {'child_exit':100, 'cleanup':'failed'}, failed_case, 1, 'failed'),
            (ready | {'child_exit':None, 'execution_error':'fixture-startup-error', 'preparation':'failed'},
             None, 1, 'not-run'),
            (None, '<testcase classname="sample" name="test"/>', 0, 'passed'),
        ]
        for fixture, xml, status, expected in cases:
            def run(command, **kwargs):
                if kwargs.get('capture'): return 'rustc'
                if fixture:
                    pipeline.write(Path(kwargs['env']['RSS_TEST_LAUNCH_RESULT']), fixture)
                if xml: self.junit(command, xml)
                return status
            with self.subTest(fixture=fixture, xml=xml), patch.object(pipeline, 'run', run):
                self.assertNotEqual(pipeline.execute(self.plan, 'providers'), 0)
                result = json.loads((self.root/'results/providers/result.json').read_text())
                outcome, = result['batches']
                self.assertEqual(outcome['entries'][0]['status'], expected)
                self.assertEqual(outcome['fixture'], fixture)

    def test_diagnostics_do_not_change_execution_verdict(self):
        launcher = self.bundle / 'rss-test-launcher'
        launcher.write_bytes(b'launcher')
        self.manifest['launcher'] = pipeline.sha(launcher)
        self.manifest['groups']['unit'][0]['launcher'] = True
        pipeline.write(self.bundle/'manifest.json', self.manifest)
        for code in (0, 9):
            for fault in ('json', 'type', 'directory', 'summary'):
                with self.subTest(code=code, fault=fault):
                    def run(command, **kwargs):
                        if kwargs.get('capture'): return 'rustc'
                        self.junit(command)
                        pipeline.write(Path(kwargs['env']['RSS_TEST_LAUNCH_RESULT']),
                                       dict(preparation='ready', execution_error=None, child_exit=code, cleanup='success'))
                        metrics = Path(kwargs['env']['RSS_TEST_METRICS_DIR'])
                        metrics.mkdir(parents=True, exist_ok=True)
                        if fault == 'directory':
                            metrics.rmdir()
                            metrics.write_text('not a directory')
                        else:
                            item = {'provider': 'all', 'phase': 'cleanup', 'outcome': 'success',
                                    'seconds': 1, 'attempts': 0, 'starts': 0}
                            if fault == 'type': item['seconds'] = True
                            (metrics / '123.jsonl').write_text('broken' if fault == 'json' else json.dumps(item) + '\n')
                        return code
                    with patch.object(pipeline, 'run', run), patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(self.root)}):
                        self.assertEqual(pipeline.execute(self.plan, 'unit'), code)
                    result = json.loads((self.root / 'results/unit/result.json').read_text())
                    self.assertEqual(result['exit'], code)
                    if fault != 'summary':
                        summary = json.loads((self.root / 'results/unit/fixture-summary.json').read_text())
                        self.assertEqual(summary['status'], 'incomplete')

    def test_attachment_phase_is_complete_without_inventing_container_starts(self):
        folder = self.root / 'fixture-metrics/0'
        folder.mkdir(parents=True)
        rows = [dict(provider='postgres', phase='network-attach', outcome=outcome,
                     seconds=0.1, starts=0, attempts=0)
                for outcome in ('success', 'error', 'cancelled')]
        (folder / '123.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in rows))
        pipeline.fixture_summary(self.root, [0])
        summary = json.loads((self.root / 'fixture-summary.json').read_text())
        self.assertEqual(summary['status'], 'complete')
        self.assertEqual(summary['records'], 3)
        self.assertEqual({row['outcome'] for row in summary['totals']}, {'success', 'error', 'cancelled'})
        self.assertEqual(sum(row['starts'] for row in summary['totals']), 0)

    def test_profile_failure_keeps_test_exit_but_blocks_gate(self):
        def run(command, **kwargs):
            if kwargs.get('capture'): return 'rustc'
            profile = self.root / 'results/unit/profiles/0/unreadable.profraw'
            profile.symlink_to(self.root / 'missing')
            return 9
        with patch.object(pipeline, 'run', run):
            self.assertEqual(pipeline.execute(self.plan, 'unit'), 2)
        result = json.loads((self.root / 'results/unit/result.json').read_text())
        self.assertEqual(result['exit'], 9)
        self.assertTrue(result['profile_error'])

    def test_cancelled_execution_saves_evidence_and_propagates(self):
        first, = self.manifest['groups']['unit']
        first['tests'].append(dict(binary='sample', name='pending'))
        self.manifest['groups']['unit'].append(first)
        pipeline.write(self.bundle/'manifest.json', self.manifest)
        def run(command, **kwargs):
            if kwargs.get('capture'): return 'rustc'
            self.junit(command)
            raise KeyboardInterrupt()
        with patch.object(pipeline, 'run', run), self.assertRaises(KeyboardInterrupt):
            pipeline.execute(self.plan, 'unit')
        result = json.loads((self.root / 'results/unit/result.json').read_text())
        self.assertIsNone(result['exit'])
        self.assertEqual(result['execution_error'], 'cancelled')
        self.assertEqual([[e['status'] for e in b['entries']] for b in result['batches']],
                         [['passed', 'unconfirmed'], ['not-run', 'not-run']])

    def test_batch_signals_wait_for_receipt_before_recording_cancellation(self):
        batch, = self.manifest['groups']['providers']
        batch['launcher'] = True
        self.manifest['groups']['providers'].append(batch)
        launcher = self.bundle/'rss-test-launcher'
        launcher.write_text(f'#!{sys.executable}\n' + """import json, os, signal, sys, time, tomllib
from pathlib import Path

def cleanup(sig, _):
    time.sleep(0.4)
    report = sys.argv[sys.argv.index('--tool-config-file') + 1].removeprefix('rss:')
    junit = tomllib.loads(Path(report).read_text())['profile']['default']['junit']['path']
    Path(junit).write_text('<testsuites><testsuite name="sample"><testcase classname="sample" name="test"/></testsuite></testsuites>')
    Path(os.environ['RSS_TEST_LAUNCH_RESULT']).write_text(json.dumps(dict(
        preparation='ready', child_exit=None, execution_error='child-execution-error', cleanup='success')))
    sys.exit(1)

signal.signal(signal.SIGINT, cleanup)
signal.signal(signal.SIGTERM, cleanup)
print('ready', flush=True)
time.sleep(8)
""")
        repo = Path(pipeline.__file__).resolve().parents[1]
        self.plan['sha'] = subprocess.check_output(['/usr/bin/git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
        self.manifest['toolchain'] = subprocess.check_output(['rustc', '-Vv'], cwd=repo, text=True)
        self.manifest['launcher'] = pipeline.sha(launcher)
        pipeline.write(self.bundle/'manifest.json', self.manifest)
        pipeline.write(self.root/'plan.json', self.plan)
        args = ['make', '-s', 'ci', 'CI_PART=providers', 'CI_PLAN=' + str(self.root/'plan.json'),
                'CI_ARTIFACTS=' + str(self.root)]
        env = os.environ | {'RSS_TARGET_POOL_N':'off', 'RSS_COMPILER_CACHE':'off',
                            'CARGO_TARGET_DIR':str(self.root/'target')}
        for key in ('MAKEFLAGS', 'MFLAGS', 'MAKELEVEL'):
            env.pop(key, None)
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=sig), subprocess.Popen(
                    args, cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, start_new_session=True) as parent:
                self.assertTrue(select.select([parent.stdout], [], [], 8)[0])
                self.assertEqual(parent.stdout.readline().strip(), 'ready')
                os.killpg(parent.pid, sig)
                _, stderr = parent.communicate(timeout=8)
                self.assertNotEqual(parent.returncode, 0, stderr)
                result = json.loads((self.root/'results/providers/result.json').read_text())
                current, pending = result['batches']
                self.assertEqual(result['cancel_signal'], sig.name)
                self.assertEqual(result['execution_error'], 'cancelled')
                self.assertEqual(current['fixture']['cleanup'], 'success')
                self.assertEqual(current['entries'][0]['status'], 'passed')
                self.assertEqual(pending['entries'][0]['status'], 'not-run')

    def test_execution_start_failure_keeps_formal_result(self):
        with patch.dict(os.environ, {'PATH': str(self.root/'missing')}):
            self.assertEqual(pipeline.run_group('unit', self.bundle, self.manifest, 'digest'), 2)
        result = json.loads((self.root / 'results/unit/result.json').read_text())
        self.assertIsNone(result['exit'])
        self.assertEqual(result['execution_error'], 'batch-start')
        self.assertEqual(result['batches'][0]['entries'][0]['status'], 'not-run')
        self.assertNotIn('junit_error', result['batches'][0])
        self.assertNotIn('sensitive', json.dumps(result))

    def test_complete_and_failed_groups_still_generate_report(self):
        self.results()
        self.assertEqual(self.report(), 0)
        path = self.root / 'results/amqp/result.json'
        result = json.loads(path.read_text())
        result['exit'] = 9
        pipeline.write(path, result)
        self.assertNotEqual(self.report(), 0)

    def test_missing_corrupt_or_mismatched_group_cannot_pass(self):
        self.results()
        path = self.root / 'results/kafka/result.json'
        good = json.loads(path.read_text())
        for field, value in [('role', 'scale'), ('entries', []), ('entries', [dict(binary='other', name='test', status='passed')])]:
            pipeline.write(path, good | {'batches': [good['batches'][0] | {field: value}]})
            self.assertNotEqual(self.report(), 0)
        for key, value in [('group','other-group'), ('manifest','other-sha'), ('batches',[]), ('exit','0')]:
            with self.subTest(key=key, value=value):
                pipeline.write(path, good | {key: value})
                self.assertNotEqual(self.report(), 0)
        for bad in ({}, [], 'corrupt', {'../../escape.profraw':'digest'}):
            pipeline.write(path, good | {'batches':[good['batches'][0] | {'profiles':bad}]})
            self.assertNotEqual(self.report(), 0)
        pipeline.write(path, good)
        (path.parent / 'profiles/0/test.profraw').write_bytes(b'corrupt')
        self.assertNotEqual(self.report(), 0)
        path.unlink()
        self.assertNotEqual(self.report(), 0)

    def test_each_batch_requires_its_own_coverage_evidence(self):
        self.manifest['groups']['unit'] *= 2
        pipeline.write(self.bundle/'manifest.json', self.manifest)
        self.results()
        folder = self.root/'results/unit'
        result = json.loads((folder/'result.json').read_text())
        result['batches'].append(result['batches'][0] | {'profiles':{}})
        pipeline.write(folder/'result.json', result)
        self.assertNotEqual(self.report(), 0)
        (folder/'profiles/1').mkdir()
        (folder/'profiles/1/test.profraw').write_bytes(b'profile')
        result['batches'][1]['profiles'] = result['batches'][0]['profiles']
        pipeline.write(folder/'result.json', result)
        self.assertEqual(self.report(), 0)

    def test_affected_does_not_claim_workspace_coverage(self):
        with patch.object(pipeline, 'run', side_effect=AssertionError('must not report')):
            self.assertEqual(pipeline.coverage(self.plan | {'full': False, 'coverage': False}), 0)

    def test_semver_cancellation_stops_entire_pipeline(self):
        with patch.dict(os.environ, {'CI_PART': 'all', 'CI_PLAN': ''}), \
             patch.object(pipeline, 'selection', return_value=self.plan), \
             patch.object(pipeline, 'semver_selection', return_value={'selected': True}), \
             patch.object(pipeline, 'semver_module') as module, \
             patch.object(pipeline, 'run', return_value='sha'), \
             patch.object(pipeline, 'checks') as checks, \
             patch.object(pipeline, 'build') as build:
            module.return_value.execute.return_value = 130
            with self.assertRaises(KeyboardInterrupt): pipeline.main()
            checks.assert_not_called()
            build.assert_not_called()

    def test_tests_all_and_docs_dispatch_and_preserve_failure(self):
        for part in ('tests', 'all', 'docs'):
            for failed in (None, 'build', 'execute', 'coverage', 'docs'):
                with self.subTest(part=part, failed=failed), ExitStack() as stack:
                    stack.enter_context(patch.dict(os.environ, {'CI_PART': part, 'CI_PLAN': ''}))
                    stack.enter_context(patch.object(pipeline, 'selection', return_value=self.plan))
                    stack.enter_context(patch.object(pipeline, 'run', return_value='sha'))
                    calls = []

                    def operation(name):
                        def invoke(*args):
                            calls.append((name, args))
                            return 9 if name == failed else 0
                        return invoke

                    for name in ('semver', 'checks', 'build', 'execute', 'coverage', 'docs'):
                        stack.enter_context(patch.object(pipeline, name, side_effect=operation(name)))
                    status = pipeline.main()
                    expected = ['semver', 'checks'] if part == 'all' else []
                    if part != 'docs':
                        expected.append('build')
                        if failed != 'build':
                            expected += ['execute'] * len(pipeline.GROUPS) + ['coverage']
                    if part in ('all', 'docs'):
                        expected.append('docs')
                    self.assertEqual([name for name, _ in calls], expected)
                    self.assertEqual(status, 9 if failed in expected else 0)
                    groups = [args[1] for name, args in calls if name == 'execute']
                    self.assertEqual(groups, list(pipeline.GROUPS) if 'execute' in expected else [])

    def test_doctests_use_only_enabled_workspace_targets(self):
        def package(name, kind, enabled):
            return {'name': name, 'id': name, 'targets': [{'kind': [kind], 'doctest': enabled}]}
        facts = {'workspace_members': ['library', 'integration', 'disabled', 'derive'], 'packages': [
            package('library', 'lib', True), package('integration', 'test', False),
            package('disabled', 'lib', False), package('derive', 'proc-macro', True),
            package('external', 'lib', True)]}
        cases = [(False, ['integration', 'disabled'], []),
                 (False, ['integration', 'library'], ['library']),
                 (True, [], ['derive', 'library'])]
        for full, selected, expected in cases:
            with self.subTest(full=full, selected=selected), patch.object(pipeline, 'run', side_effect=[json.dumps(facts), 7]) as run:
                self.assertEqual(pipeline.docs(self.plan | {'full': full, 'packages': selected}), 7 if expected else 0)
                self.assertEqual(run.call_count, 2 if expected else 1)
                if expected:
                    self.assertEqual(run.call_args.args[0], ['cargo', 'test', '--doc', '--locked', '--all-features',
                                                           *[a for name in expected for a in ('-p', name)], '--no-fail-fast'])
        with patch.object(pipeline, 'run', return_value=json.dumps(facts)):
            with self.assertRaisesRegex(ValueError, 'unknown workspace packages'):
                pipeline.docs(self.plan | {'full': False, 'packages': ['missing']})
        with patch.object(pipeline, 'run', side_effect=RuntimeError('metadata failed')):
            with self.assertRaisesRegex(RuntimeError, 'metadata failed'):
                pipeline.docs(self.plan)

    def test_real_integration_only_doctests_skip_without_hiding_library_failures(self):
        # A real Cargo workspace proves target classification, not a second hand-written inventory.
        import subprocess
        root = self.root / 'doctest-workspace'
        root.mkdir()
        (root / 'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers=["library","integration"]\n')
        for name, source, content in [('library', 'src/lib.rs', '//! ```\n//! compile_error!("doctest must execute");\n//! ```\n'),
                                      ('integration', 'tests/suite.rs', '#[test] fn test() {}')]:
            directory = root / name
            (directory / source).parent.mkdir(parents=True)
            (directory / 'Cargo.toml').write_text(f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2024"\n')
            (directory / source).write_text(content)
        subprocess.run(['cargo', 'generate-lockfile'], cwd=root, check=True, capture_output=True, timeout=30)
        def invoke(command, *, capture=False):
            result = subprocess.run(command, cwd=root, text=True, capture_output=True, timeout=60)
            if capture:
                result.check_returncode()
                return result.stdout
            return result.returncode
        with patch.object(pipeline, 'run', invoke):
            self.assertEqual(pipeline.docs(self.plan | {'full': False, 'packages': ['integration']}), 0)
            self.assertNotEqual(pipeline.docs(self.plan | {'full': False, 'packages': ['integration', 'library']}), 0)
            self.assertNotEqual(pipeline.docs(self.plan), 0)

    def test_empty_selection_skips_tests_and_docs(self):
        for part in ('tests', 'all', 'docs'):
            with self.subTest(part=part), ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, {'CI_PART': part, 'CI_PLAN': ''}))
                stack.enter_context(patch.object(pipeline, 'selection',
                                                return_value=self.plan | {'full': False, 'packages': []}))
                stack.enter_context(patch.object(pipeline, 'run', return_value='sha'))
                checks = stack.enter_context(patch.object(pipeline, 'checks', return_value=0))
                semver = stack.enter_context(patch.object(pipeline, 'semver', return_value=0))
                for name in ('build', 'execute', 'coverage', 'docs'):
                    stack.enter_context(patch.object(pipeline, name, side_effect=AssertionError(name)))
                self.assertEqual(pipeline.main(), 0)
                self.assertEqual(checks.call_count, int(part == 'all'))
                self.assertEqual(semver.call_count, int(part == 'all'))

    def test_archive_or_toolchain_mismatch_rejected_before_execution(self):
        with patch.object(pipeline, 'run', return_value='wrong-toolchain'):
            with self.assertRaisesRegex(ValueError, 'identity'): pipeline.load_build(self.plan, self.root / 'snapshot')
        (self.bundle / 'workspace.tar.zst').write_bytes(b'corrupted')
        with patch.object(pipeline, 'run', return_value='rustc'):
            with self.assertRaisesRegex(ValueError, 'corrupt'): pipeline.load_build(self.plan, self.root / 'snapshot')

    def test_replaced_archive_cannot_claim_an_earlier_run(self):
        self.results()
        old = pipeline.sha(self.bundle / 'manifest.json')

        def replace(command, *, capture=False, env=None, batch=False):
            if capture:
                return 'rustc'
            self.assertTrue(batch)
            archive = self.bundle / 'workspace.tar.zst'
            archive.write_bytes(b'new archive')
            pipeline.write(self.bundle / 'manifest.json', self.manifest | {'archives': {'workspace': {'digest': pipeline.sha(archive)}}})
            used = Path(command[command.index('--archive-file') + 1])
            self.assertEqual(used.read_bytes(), b'archive')
            self.junit(command)
            (self.root / 'results/unit/profiles/0/test.profraw').write_bytes(b'profile')
            return 0

        with patch.object(pipeline, 'run', replace):
            self.assertEqual(pipeline.execute(self.plan, 'unit'), 0)
        result = json.loads((self.root / 'results/unit/result.json').read_text())
        self.assertEqual(result['manifest'], old)
        self.assertNotEqual(self.report(), 0)


if __name__ == '__main__':
    unittest.main()
