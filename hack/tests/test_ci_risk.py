"""Exercise test-owned selection through real Git revisions, Cargo archives and nextest."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HACK = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('risk_pipeline', HACK / 'ci-pipeline.py')
pipeline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pipeline)


class ConsumerProof(unittest.TestCase):
    def test_target_declaration_selects_and_executes_its_own_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            artifacts = root / 'artifacts'
            (root / '.config').mkdir()
            (root / '.config/nextest.toml').write_text('[profile.risk]\narchive.include = []\n')
            (root / 'hack').mkdir()
            for name in ('ci-impact.py', 'ci_risk.py'):
                shutil.copyfile(HACK / name, root / 'hack' / name)
            (root / '.gitignore').write_text('/artifacts/\n/target/\n__pycache__/\n')
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=["engine","proof-integration"]\nresolver="2"\n')
            for name in ('engine', 'proof-integration'):
                pkg = root / name
                (pkg / 'src').mkdir(parents=True)
                (pkg / 'Cargo.toml').write_text(f'[package]\nname="{name}"\nversion="0.0.1"\nedition="2024"\n')
                (pkg / 'src/lib.rs').touch()
            pkg = root / 'proof-integration'
            with (pkg / 'Cargo.toml').open('a') as f:
                f.write('[features]\nenabled=[]\n[dev-dependencies]\nengine={path="../engine"}\n')
            (pkg / 'tests').mkdir()
            header = '/* rss-ci\n[[risk_group]]\nid="engine.socket"\nowner_package="engine"\n'
            source = pkg / 'tests/socket.rs'
            cases = ('#[cfg(not(feature="enabled"))] mod off { #[test] fn same() { assert!(!cfg!(feature="enabled")); } }\n'
                     '#[cfg(feature="enabled")] mod on { #[test] fn same() { assert!(cfg!(feature="enabled")); } }\n')
            source.write_text(header + 'namespace="off"\n*/\n' + cases)
            def command(*args):
                return subprocess.run(args, cwd=root, check=True, capture_output=True, text=True).stdout.strip()
            def commit(msg):
                command('/usr/bin/git', 'add', '.')
                command('/usr/bin/git','-c','user.name=CI','-c','user.email=ci@example.com','commit','-qm',msg)
                return command('/usr/bin/git', 'rev-parse', 'HEAD')
            command('cargo', 'generate-lockfile', '--offline')
            command('/usr/bin/git','init','-q')
            base = commit('base')
            source.write_text(header + 'namespace="on"\nfeatures=["enabled"]\n*/\n' + cases)
            head = commit('change test-owned group')
            env = dict(CI_BASE=base, CI_HEAD=head, CI_FULL='0', CI_FILTER='all()', CARGO_TARGET_DIR=str(root/'target'))
            with patch.dict(os.environ, env), patch.object(pipeline, 'ROOT', root), patch.object(pipeline, 'ARTIFACTS', artifacts):
                from contextlib import chdir
                with chdir(root):
                    plan = pipeline.selection()
                    chosen, = plan['risk_groups']
                    self.assertTrue(chosen['selected'])
                    self.assertEqual({t['side'] for t in chosen['triggers']}, {'base','head'})
                    self.assertEqual(pipeline.build(plan), 0)
                    manifest = json.loads((artifacts/'build/manifest.json').read_text())
                    batch, = manifest['groups']['providers']
                    test, = batch['tests']
                    self.assertEqual((test['package'], test['name']), ('proof-integration','on::same'))
                    self.assertEqual(test['risks'], [['engine','engine.socket']])
                    self.assertIn(['enabled'], manifest['archives'][batch['archive']]['features']['proof-integration/Cargo.toml'])
                    self.assertEqual(pipeline.execute(plan, 'providers'), 0)
                    with patch.dict(os.environ, {'CI_FILTER':'binary(=socket) and test(/^on::/)' }):
                        explicit = pipeline.selection()
                        specs = list(pipeline.archive_specs(explicit))
                        self.assertEqual(len(specs), 1)
                        self.assertEqual(specs[0][2][0]['binary'], 'socket')
                    chosen['namespace'] = 'missing'
                    with self.assertRaisesRegex(ValueError, 'zero runnable|unowned'):
                        pipeline.build(plan)

    def test_equivalent_feature_requests_have_one_execution_archive(self):
        group = dict(id='one', consumer='proof-integration', binary='suite', default=True,
                     features=[], selected=True)
        plan = dict(packages=['proof-integration'], full=False, requested='all()',
                    risk_groups=[group, group | {'id':'two','features':['already-default']}])
        with patch.object(pipeline, 'run', return_value='proof-integration v1|already-default,default'):
            specs = list(pipeline.archive_specs(plan))
        self.assertEqual(len(specs), 1)
        self.assertEqual({g['id'] for g in specs[0][2]}, {'one','two'})

    def test_actual_binary_identity_and_role_conflicts(self):
        group = dict(id='one', consumer='sample', binary='first', namespace='', selected=True, role='regular',
                     brokers=[], reason='regular-full', triggers=[], owner_package='sample')
        members = [group, group | {'id':'two'}, group | {'id':'three','binary':'second'}]
        available = {('sample', f'sample::{b}', 'same'):False for b in ('first','second')}
        plan = dict(requested='all()', risk_groups=members)
        rows = pipeline.archived_tests(plan, members, [], {}, available, [])
        self.assertEqual([(r['binary'], r['risks']) for r in rows],
                         [('sample::first',[('sample','one'),('sample','two')]), ('sample::second',[('sample','three')])])
        missing = group | {'owner_package':'second-owner', 'namespace':'absent'}
        with self.assertRaisesRegex(ValueError, 'zero runnable'):
            pipeline.archived_tests(plan, members + [missing], [], {}, available, [])
        with self.assertRaisesRegex(ValueError, 'conflicting roles'):
            pipeline.archived_tests(plan, members + [group | {'role':'child'}], [], {}, available, [])

if __name__ == '__main__':
    unittest.main()
