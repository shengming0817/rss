"""Exercise test-owned selection through real Git revisions, Cargo archives and nextest."""
import importlib.util
import json
import os
from pathlib import Path
import re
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
            (root / '.gitignore').write_text('/target/\n__pycache__/\n')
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
                    (root/'unexpected.rs').touch()
                    with self.assertRaisesRegex(ValueError, 'clean candidate'):
                        pipeline.verify_source(plan)
                    (root/'unexpected.rs').unlink()
                    chosen['namespace'] = 'missing'
                    with self.assertRaisesRegex(ValueError, 'zero runnable|unowned'):
                        pipeline.build(plan)

    def test_shared_target_source_and_unrelated_cross_package_input_execute(self):
        from contextlib import chdir
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root/'hack').mkdir()
            for name in ('ci-impact.py', 'ci_risk.py'):
                shutil.copyfile(HACK/name, root/'hack'/name)
            (root/'.config').mkdir()
            (root/'.config/nextest.toml').write_text('[profile.risk]\narchive.include=[]\n')
            (root/'.gitignore').write_text('/target/\n__pycache__/\n')
            (root/'Cargo.toml').write_text('[workspace]\nmembers=["engine","shared","proof-integration","other-integration"]\nresolver="2"\n')
            def command(*args):
                return subprocess.run(args, cwd=root, check=True, capture_output=True, text=True).stdout.strip()
            def commit():
                command('/usr/bin/git','add','Cargo.toml','Cargo.lock','engine','shared','proof-integration','other-integration','support','hack','.config','.gitignore')
                command('/usr/bin/git','-c','user.name=CI','-c','user.email=ci@example.com','commit','-qm','fixture')
                return command('/usr/bin/git','rev-parse','HEAD')
            def group(id, options=''):
                return f'/* rss-ci\n[[risk_group]]\nid="{id}"\nowner_package="engine"\n{options}*/\n'
            for name in ('engine','shared','proof-integration','other-integration'):
                package = root/name
                package.mkdir()
                manifest = '[package]\nname="'+name+'"\nversion="0.0.1"\nedition="2024"\n'
                if name.endswith('-integration'):
                    (package/'tests').mkdir()
                    manifest += '[dev-dependencies]\nengine={path="../engine"}\n'
                else:
                    (package/'src').mkdir()
                    (package/'src/lib.rs').write_text('pub const VALUE: u32 = 0;\n')
                (package/'Cargo.toml').write_text(manifest)
            (root/'engine/src/private.rs').write_text('pub(crate) const VALUE: u32 = 0;\n')
            (root/'engine/src/lib.rs').write_text('mod private; pub fn value()->u32 {private::VALUE}\n')
            # The workspace's existing T1 compiler partition also works on this miniature fixture.
            (root/'engine/tests').mkdir()
            (root/'engine/tests/consumer.rs').write_text('#[test] fn public_api() {let _=engine::value();}\n')
            (root/'support').mkdir()
            unowned = root/'support/shared.rs'
            unowned.write_text('pub const VALUE:u32=0;\n')
            targets=root/'proof-integration/tests'
            source=targets/'dr.rs'
            source.write_text(group('dr','inputs=["src/private.rs"]\n')+
                              'pub const VALUE:u32=0; #[test] fn own() {let _=VALUE;}\n')
            (targets/'secondary.rs').write_text(group('secondary')+
                '#[path="dr.rs"] mod reused; #[test] fn reader(){assert_eq!(reused::VALUE,0);}\n')
            (targets/'extra.rs').write_text(group('external','role="scale"\nworkspace_inputs=["shared/src/lib.rs","support/shared.rs"]\n')+
                '#[path="../../shared/src/lib.rs"] mod shared; #[test] fn reader(){assert_eq!(shared::VALUE,0);}\n')
            (root/'other-integration/tests/suite.rs').write_text(group('other')+'#[path="../../support/shared.rs"] mod raw; #[test] fn own() {let _=engine::value(); assert_eq!(raw::VALUE,0);}\n')
            command('cargo','generate-lockfile','--offline')
            command('/usr/bin/git','init','-q')
            base=commit()
            with chdir(root), patch.object(pipeline,'ROOT',root), patch.object(pipeline,'ARTIFACTS',root/'proof-output'), patch.dict(
                    os.environ,dict(CI_FULL='0',CI_FILTER='all()', CARGO_TARGET_DIR=str(root/'target'))):
                for path, text, expected in [(source, source.read_text().replace('VALUE:u32=0','VALUE:u32=1'), 'secondary'),
                                              (root/'shared/src/lib.rs','pub const VALUE:u32=1;\n','extra'),
                                              (root/'engine/src/private.rs','pub(crate) const VALUE:u32=1;\n','')]:
                    path.write_text(text)
                    head=commit()
                    with patch.dict(os.environ,dict(CI_HEAD=head,CI_BASE=base)):
                        plan=pipeline.selection()
                    base=head
                    selected={g['id'] for g in plan['risk_groups'] if g['selected']}
                    if not expected:
                        self.assertEqual(selected, {'other','dr'})
                        continue
                    self.assertEqual(pipeline.build(plan),0)
                    compiled=json.loads((root/'proof-output/build/manifest.json').read_text())
                    tests=[t for b in compiled['groups']['providers'] for t in b['tests']]
                    self.assertIn('proof-integration::'+expected, {t['binary'] for t in tests})
                    self.assertNotEqual(pipeline.execute(plan,'providers'),0)

                unowned.write_text('pub const VALUE:u32=1;\n')
                with patch.dict(os.environ,dict(CI_HEAD=commit(),CI_BASE=base)):
                    plan=pipeline.selection()
                self.assertTrue(plan['full'])
                for g in plan['risk_groups']:
                    self.assertTrue(g['selected'])
                    self.assertIn('support/shared.rs', {e['changed_input'] for e in g['triggers']})
                rejected = subprocess.run(['cargo','test','--locked','-p','other-integration','--test','suite'],
                                          cwd=root,capture_output=True,text=True)
                self.assertEqual(rejected.returncode,101)
                self.assertIn('own ... FAILED',rejected.stdout)

    def test_discovery_profiles_cannot_satisfy_an_execution_batch(self):
        """A successful _exit bypasses LLVM's atexit flush; listing still exits normally."""
        from contextlib import chdir
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for d in ('hack', '.config', 'engine/src', 'engine/tests', 'postgres-integration/tests'):
                (root/d).mkdir(parents=True)
            for f in ('ci-impact.py','ci_risk.py'):
                shutil.copyfile(HACK/f, root/'hack'/f)
            # Use the real coverage wrapper and profile. Production per-target overrides
            # reference packages and binaries outside this miniature Cargo workspace.
            config = (HACK.parent/'.config/nextest.toml').read_text()
            sections = re.split(r'(?m)(?=^\[)', config)
            (root/'.config/nextest.toml').write_text(''.join(
                section for section in sections if not section.startswith('[[profile.default.overrides]]')))
            (root/'.gitignore').write_text('/target/\n__pycache__/\n')
            (root/'Cargo.toml').write_text('[workspace]\nmembers=["engine","postgres-integration"]\nresolver="2"\n')
            (root/'engine/Cargo.toml').write_text('[package]\nname="engine"\nversion="0.0.1"\nedition="2024"\n')
            (root/'engine/src/lib.rs').write_text('pub fn value()->u32 {7}\n')
            (root/'engine/tests/consumer.rs').write_text('#[test] fn check() {assert_eq!(engine::value(),7)}\n')
            (root/'postgres-integration/Cargo.toml').write_text('[package]\nname="postgres-integration"\nversion="0.0.1"\nedition="2024"\n[dev-dependencies]\nengine={path="../engine"}\n')
            cases = root/'postgres-integration/tests'
            (cases/'consumers.rs').write_text('/* rss-ci\n[[risk_group]]\nid="child"\nowner_package="engine"\nrole="child"\n*/\n#[test] #[ignore] fn child() {}\n')
            (cases/'local_projection.rs').write_text('/* rss-ci\n[[risk_group]]\nid="execution"\nowner_package="engine"\n*/\n'
                'unsafe extern "C" {fn _exit(n:i32)->!;}\n#[test] fn actual() {\n'
                'assert_eq!(engine::value(),7); if std::env::var_os("RSS_PROBE_NO_FLUSH").is_some(){unsafe{_exit(0)}} }\n')
            for cmd in (['cargo','generate-lockfile','--offline'], ['/usr/bin/git','init','-q'], ['/usr/bin/git','add','.'],
                        ['/usr/bin/git','-c','user.name=CI','-c','user.email=ci@example.com','commit','-qm','coverage fixture']):
                subprocess.run(cmd,cwd=root,check=True,capture_output=True)
            artifacts=root/'ci-output'
            env=dict(CI_FULL='1', CI_BASE='HEAD', CI_HEAD='HEAD', CI_FILTER='all()', CARGO_TARGET_DIR=str(root/'target'))
            with chdir(root), patch.object(pipeline,'ROOT',root), patch.object(pipeline,'ARTIFACTS',artifacts), patch.dict(os.environ,env):
                plan=pipeline.selection()
                self.assertEqual(pipeline.build(plan),0)
                for lane in pipeline.GROUPS:
                    self.assertEqual(pipeline.execute(plan,lane),0)
                self.assertEqual(pipeline.coverage(plan),0)
                with patch.dict(os.environ, {'RSS_PROBE_NO_FLUSH':'1'}):
                    self.assertEqual(pipeline.execute(plan,'providers'),0)
                result=json.loads((artifacts/'results/providers/result.json').read_text())
                self.assertEqual(result['batches'][0]['profiles'],{})
                self.assertNotEqual(pipeline.coverage(plan),0)


    def test_roles_reach_the_actual_process_in_one_consumer_archive(self):
        from contextlib import chdir
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root/'hack').mkdir()
            for name in ('ci-impact.py', 'ci_risk.py'):
                shutil.copyfile(HACK/name, root/'hack'/name)
            (root/'.gitignore').write_text('/target/\n__pycache__/\n')
            (root/'Cargo.toml').write_text('[package]\nname="roles-integration"\nversion="0.1.0"\nedition="2024"\n')
            (root/'tests').mkdir()
            (root/'.config').mkdir()
            (root/'.config/nextest.toml').write_text('[profile.risk]\narchive.include=[]\n')
            roles = ('regular', 'scale', 'measurement', 'child')
            header = ''.join(f'[[risk_group]]\nid="group.{role}"\nowner_package="roles-integration"\n'
                             f'namespace="{role}"\nrole="{role}"\n' for role in roles)
            (root/'tests/suite.rs').write_text('/* rss-ci\n' + header + '*/\n' + r'''
mod regular {
    #[test]
    fn parent() {
        assert!(std::env::var_os("CI_MEASUREMENT").is_none());
        assert!(std::env::var_os("RSS_MEASUREMENT_REVISION").is_none());
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child::run", "--nocapture"]).env("PARENT_INVOKED", "1").output().unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout).unwrap().contains("parent-only marker"));
    }
}
mod child {
    #[test] fn run() { assert!(std::env::var_os("PARENT_INVOKED").is_some()); println!("parent-only marker"); }
    #[test] fn run_again() { panic!("child sibling must never run"); }
}
mod scale {
    #[test] #[ignore] fn accepted_cost() { assert!(std::env::var_os("CI_MEASUREMENT").is_none()); }
}
mod measurement {
    #[test] #[ignore] fn measure() {
        let proof = std::path::PathBuf::from(std::env::var_os("RSS_RECIPE_PROOF").unwrap());
        std::fs::write(proof.with_extension("sha"), std::env::var("RSS_MEASUREMENT_REVISION").unwrap()).unwrap();
        std::fs::write(proof, std::env::var("CI_MEASUREMENT").unwrap()).unwrap();
    }
}
''')
            for args in (['cargo','generate-lockfile','--offline'], ['/usr/bin/git','init','-q'], ['/usr/bin/git','add','.'],
                         ['/usr/bin/git','-c','user.name=CI','-c','user.email=ci@example.com','commit','-qm','roles']):
                subprocess.run(args, cwd=root, check=True, capture_output=True)
            artifacts = root/'proof-output'
            env = dict(CI_BASE='HEAD', CI_HEAD='HEAD', CI_FULL='0', CI_FILTER='binary(=suite)',
                       RSS_RECIPE_PROOF=str(root/'target/observed-recipe.json'), RSS_MEASUREMENT_REVISION='untrusted',
                       CI_MEASUREMENT='{"baseline":"ref","load":4,"configuration":"bounded"}',
                       CARGO_TARGET_DIR=str(root/'target'))
            with chdir(root), patch.object(pipeline,'ROOT',root), patch.object(pipeline,'ARTIFACTS',artifacts), patch.dict(os.environ,env):
                plan = pipeline.selection(env['CI_MEASUREMENT'])
                self.assertEqual(pipeline.build(plan), 0)
                manifest = json.loads((artifacts/'build/manifest.json').read_text())
                self.assertEqual(len(manifest['archives']), 1)
                subprocess.run(['/usr/bin/git','-c','user.name=CI','-c','user.email=ci@example.com',
                                'commit','--allow-empty','-qm','advance checkout after archiving'], cwd=root, check=True)
                self.assertEqual(pipeline.execute(plan, 'providers'), 0)
                self.assertEqual(Path(env['RSS_RECIPE_PROOF']).with_suffix('.sha').read_text(), plan['sha'])
                result = json.loads((artifacts/'results/providers/result.json').read_text())
                self.assertEqual(json.loads(Path(env['RSS_RECIPE_PROOF']).read_text()), json.loads(env['CI_MEASUREMENT']))
                self.assertEqual({(b['role'], e['name'], e['status']) for b in result['batches'] for e in b['entries']},
                                 {('regular', 'regular::parent', 'passed'), ('scale', 'scale::accepted_cost', 'passed'),
                                  ('measurement', 'measurement::measure', 'passed')})
                for scope, recipe, error in [('child', '', 'no runnable tests'),
                                             ('regular', env['CI_MEASUREMENT'], 'no runnable measurement'),
                                             ('measurement', '', 'no runnable tests')]:
                    with patch.dict(os.environ, dict(CI_FILTER=f'binary(=suite) and test(/^{scope}::/)', CI_MEASUREMENT=recipe)):
                        with self.assertRaisesRegex(ValueError, error):
                            pipeline.build(pipeline.selection(recipe))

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
                     brokers=[], owns_containers=False, reason='regular-full', triggers=[], owner_package='sample')
        members = [group, group | {'id':'two'}, group | {'id':'three','binary':'second'}]
        available = {('sample', f'sample::{b}', 'same'):False for b in ('first','second')}
        plan = dict(requested='all()', risk_groups=members)
        rows = pipeline.archived_tests(plan, members, [], {}, available, [])
        self.assertEqual([(r['binary'], r['risks']) for r in rows],
                         [('sample::first',[('sample','one'),('sample','two')]), ('sample::second',[('sample','three')])])
        broker_owner = group | {'id':'broker', 'brokers':['mqtt'], 'selected':False}
        paired = pipeline.archived_tests(plan, members + [broker_owner], [], {}, available, [])
        self.assertEqual(paired[0]['brokers'], ['mqtt'])
        self.assertNotIn(('sample','broker'), paired[0]['risks'])
        missing = group | {'owner_package':'second-owner', 'namespace':'absent'}
        with self.assertRaisesRegex(ValueError, 'zero runnable'):
            pipeline.archived_tests(plan, members + [missing], [], {}, available, [])
        with self.assertRaisesRegex(ValueError, 'conflicting roles'):
            pipeline.archived_tests(plan, members + [group | {'role':'child'}], [], {}, available, [])

if __name__ == '__main__':
    unittest.main()
