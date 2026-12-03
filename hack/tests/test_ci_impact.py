#!/usr/bin/env python3
"""Contract for affected packages and provider test selection."""

from __future__ import annotations

import fcntl
import importlib.util
import json
import re
import os
from pathlib import Path
import shlex
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


RSS_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SELECTOR = [sys.executable, str(RSS_ROOT / "hack" / "ci-impact.py")]


def selector_command() -> list[str]:
    override = os.environ.get("CI_IMPACT_COMMAND")
    return shlex.split(override) if override else DEFAULT_SELECTOR


class FixtureRepo:
    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rss-ci-impact-")
        self.root = Path(self._tmp.name)
        self._write(
            "Cargo.toml",
            """[workspace]
resolver = "2"
members = [
  "crates/core",
  "crates/leaf",
  "crates/other",
  "crates/dev-consumer",
  "crates/build-consumer",
  "crates/optional-consumer",
  "tests/leaf-integration",
  "tests/other-integration",
]
""",
        )
        self._package("crates/core", "core")
        self._package("crates/leaf", "leaf", dependencies={"core": "../core"})
        self._package("crates/other", "other")
        self._package(
            "crates/dev-consumer",
            "dev-consumer",
            dev_dependencies={"core": "../core"},
        )
        self._package(
            "crates/build-consumer",
            "build-consumer",
            build_dependencies={"core": "../core"},
        )
        self._package(
            "crates/optional-consumer",
            "optional-consumer",
            optional_dependencies={"core": "../core"},
        )
        self._package(
            "tests/leaf-integration",
            "leaf-integration",
            dependencies={"leaf": "../../crates/leaf"},
            publish=False,
        )
        self._package(
            "tests/other-integration",
            "other-integration",
            dependencies={"other": "../../crates/other"},
            publish=False,
        )
        self._write("crates/leaf/src/obsolete.rs", "pub const OBSOLETE: bool = true;\n")
        self._write("README.md", "fixture\n")
        self._write("docs/guide.md", "guide\n")
        self.git("init", "-q")
        self.git("config", "user.email", "ci-impact@example.invalid")
        self.git("config", "user.name", "CI Impact Test")
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1"],
            cwd=self.root,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.commit("base")
        self.base = self.git("rev-parse", "HEAD").stdout.strip()

    def close(self) -> None:
        self._tmp.cleanup()

    def _write(self, relative: str, content: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _package(
        self,
        relative: str,
        name: str,
        *,
        dependencies: dict[str, str] | None = None,
        dev_dependencies: dict[str, str] | None = None,
        build_dependencies: dict[str, str] | None = None,
        optional_dependencies: dict[str, str] | None = None,
        publish: bool = True,
    ) -> None:
        manifest = [
            "[package]",
            f'name = "{name}"',
            'version = "0.1.0"',
            'edition = "2024"',
        ]
        if not publish:
            manifest.append("publish = false")
        for heading, values in (
            ("dependencies", dependencies),
            ("dev-dependencies", dev_dependencies),
            ("build-dependencies", build_dependencies),
        ):
            if values:
                manifest.extend(["", f"[{heading}]"])
                manifest.extend(
                    f'{dependency} = {{ path = "{path}" }}'
                    for dependency, path in values.items()
                )
        if optional_dependencies:
            manifest.extend(["", "[features]", 'default = []', 'integration = ["dep:core"]'])
            manifest.extend(["", "[dependencies]"])
            manifest.extend(
                f'{dependency} = {{ path = "{path}", optional = true }}'
                for dependency, path in optional_dependencies.items()
            )
        self._write(f"{relative}/Cargo.toml", "\n".join(manifest) + "\n")
        self._write(f"{relative}/src/lib.rs", f"pub const NAME: &str = \"{name}\";\n")

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/usr/bin/git", *args],
            cwd=self.root,
            check=check,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def change(self, relative: str, content: str = "changed\n") -> str:
        self._write(relative, content)
        return self.commit(f"change {relative}")

    def delete(self, relative: str) -> str:
        (self.root / relative).unlink()
        return self.commit(f"delete {relative}")

    def rename(self, source: str, destination: str) -> str:
        destination_path = self.root / destination
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(self.root / source, destination_path)
        return self.commit(f"rename {source}")

    def copy(self, source: str, destination: str) -> str:
        destination_path = self.root / destination
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.root / source, destination_path)
        return self.commit(f"copy {source}")

    def select(
        self,
        *,
        base: str | None = None,
        head: str = "HEAD",
        environment: dict[str, str] | None = None,
    ) -> tuple[bytes, dict]:
        process_environment = os.environ.copy()
        process_environment.update(environment or {})
        result = subprocess.run(
            [
                *selector_command(),
                "--base",
                base or self.base,
                "--head",
                head,
            ],
            cwd=self.root,
            check=False,
            env=process_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._last_result = result
        self.assert_selector_process(result)
        raw = result.stdout
        if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
            raise AssertionError(f"selector stdout is not one JSON line: {raw!r}")
        decision = json.loads(raw)
        if set(decision) != {"full", "packages", "reasons", "risk_groups"}:
            raise AssertionError(f"unexpected schema/order: {decision!r}")
        if type(decision["full"]) is not bool:
            raise AssertionError(f"full is not bool: {decision!r}")
        for key in ("packages", "reasons"):
            values = decision[key]
            if not isinstance(values, list):
                raise AssertionError(f"{key} is not a list: {decision!r}")
            if not all(isinstance(value, str) and value for value in values):
                raise AssertionError(f"{key} contains invalid values: {decision!r}")
            if values != sorted(set(values)):
                raise AssertionError(f"{key} is not sorted and unique: {decision!r}")
        if decision["full"]:
            if decision["packages"] or not decision["reasons"]:
                raise AssertionError(f"invalid full decision: {decision!r}")
        return raw, decision

    def assert_selector_process(self, result: subprocess.CompletedProcess[bytes]) -> None:
        if result.returncode != 0:
            raise AssertionError(
                f"selector exited {result.returncode}: {result.stderr.decode(errors='replace')}"
            )


class CiImpactContract(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = FixtureRepo()

    def tearDown(self) -> None:
        self.repo.close()

    def assert_decision(
        self,
        decision: dict,
        *,
        full: bool,
        packages: list[str],
        reason: str,
    ) -> None:
        self.assertEqual(decision["full"], full)
        self.assertEqual(decision["packages"], packages)
        self.assertIn(reason, decision["reasons"])

    def test_no_changes_is_empty_and_stable(self) -> None:
        first, decision = self.repo.select(head=self.repo.base)
        second, _ = self.repo.select(head=self.repo.base)
        self.assertEqual(first, second)
        self.assert_decision(decision, full=False, packages=[], reason="no-changes")

    def test_docs_only_skips_packages(self) -> None:
        head = self.repo.change("docs/guide.md", "updated\n")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=False, packages=[], reason="docs-only")

    def test_skill_markdown_skips_packages_but_executable_inputs_do_not(self) -> None:
        for prefix in (".claude/skills/", ".codex/skills/"):
            with self.subTest(prefix=prefix):
                head = self.repo.change(prefix + "ship/SKILL.md", "workflow instructions\n")
                _, decision = self.repo.select(head=head)
                self.assert_decision(decision, full=False, packages=[], reason="docs-only")
        for prefix in (".claude/skills/", ".codex/skills/"):
            with self.subTest(executable_prefix=prefix):
                head = self.repo.change(prefix + "ship/check.sh", "#!/bin/sh\nexit 1\n")
                _, decision = self.repo.select(head=head)
                self.assert_decision(decision, full=True, packages=[], reason="unknown-path")
                self.repo.git("reset", "--hard", self.repo.base)

    def test_skill_moves_and_copies_are_docs_but_unknown_inputs_remain_full(self) -> None:
        for operation in ("rename", "copy", "unknown"):
            with self.subTest(operation=operation):
                self.repo.git("reset", "--hard", self.repo.base)
                source = ".codex/skills/ship/SKILL.md"
                base = self.repo.change(source, "specific workflow instructions\n")
                self.repo.change("README.md", "updated guide\n")
                if operation == "unknown":
                    head = self.repo.change("unowned/check.py", "raise RuntimeError()\n")
                else:
                    head = getattr(self.repo, operation)(source, ".codex/skills/fix/SKILL.md")
                _, decision = self.repo.select(base=base, head=head)
                self.assert_decision(decision, full=operation == "unknown", packages=[],
                    reason="unknown-path" if operation == "unknown" else "docs-only")

    def test_documentation_is_neutral_in_package_changes(self) -> None:
        self.repo.change("README.md", "new public API\n")
        self.repo.change(".claude/skills/ship/SKILL.md", "instructions\n")
        self.repo.delete("docs/guide.md")
        head = self.repo.change("crates/core/src/lib.rs")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=False, packages=[
            "build-consumer", "core", "dev-consumer", "leaf",
            "leaf-integration", "optional-consumer",
        ], reason="package-change")
        head = self.repo.change("Makefile", "ci:\n\tfalse\n")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=True, packages=[], reason="global-input")

    def test_every_controlled_root_document_is_docs_only(self) -> None:
        for relative in sorted(
            {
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
        ):
            with self.subTest(relative=relative):
                repo = FixtureRepo()
                try:
                    head = repo.change(relative)
                    _, decision = repo.select(head=head)
                    self.assert_decision(
                        decision, full=False, packages=[], reason="docs-only"
                    )
                finally:
                    repo.close()

    def test_leaf_selects_its_integration_reverse_dependency(self) -> None:
        head = self.repo.change("crates/leaf/src/lib.rs")
        _, decision = self.repo.select(head=head)
        self.assert_decision(
            decision,
            full=False,
            packages=["leaf", "leaf-integration"],
            reason="package-change",
        )

    def test_reverse_closure_includes_normal_dev_and_build_edges(self) -> None:
        head = self.repo.change("crates/core/src/lib.rs")
        _, decision = self.repo.select(head=head)
        self.assert_decision(
            decision,
            full=False,
            packages=[
                "build-consumer",
                "core",
                "dev-consumer",
                "leaf",
                "leaf-integration",
                "optional-consumer",
            ],
            reason="package-change",
        )

    def test_nested_package_uses_the_deepest_package_root(self) -> None:
        self.repo._package("crates/leaf/nested", "nested")
        workspace = (self.repo.root / "Cargo.toml").read_text(encoding="utf-8")
        self.repo._write(
            "Cargo.toml",
            workspace.replace(
                '  "crates/leaf",\n',
                '  "crates/leaf",\n  "crates/leaf/nested",\n',
            ),
        )
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1"],
            cwd=self.repo.root,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.repo.base = self.repo.commit("add nested package")
        head = self.repo.change("crates/leaf/nested/src/lib.rs")
        _, decision = self.repo.select(head=head)
        self.assert_decision(
            decision,
            full=False,
            packages=["nested"],
            reason="package-change",
        )

    def test_known_package_deletion_remains_selective(self) -> None:
        head = self.repo.delete("crates/leaf/src/obsolete.rs")
        _, decision = self.repo.select(head=head)
        self.assert_decision(
            decision,
            full=False,
            packages=["leaf", "leaf-integration"],
            reason="package-change",
        )

    def test_selector_and_its_tests_use_script_checks_and_preserve_mixed_impact(self):
        self.repo.change("hack/ci-impact.py", "# selector change\n")
        self.repo.change("hack/tests/test_ci_impact.py", "# contract change\n")
        head = self.repo.change("docs/guide.md", "verification scope\n")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=False, packages=[], reason="selector-only")
        head = self.repo.change("crates/leaf/src/lib.rs")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=False, packages=["leaf", "leaf-integration"], reason="package-change")
        head = self.repo.change("Makefile")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=True, packages=[], reason="global-input")

    def test_ci_inputs_are_full(self) -> None:
        for relative in ("Makefile", ".config/nextest.toml", ".github/workflows/ci.yml"):
            with self.subTest(relative=relative):
                head = self.repo.change(relative)
                _, decision = self.repo.select(head=head)
                self.assert_decision(decision, full=True, packages=[], reason="global-input")

    def test_global_workspace_setting_is_full(self):
        manifest = self.repo.root / "Cargo.toml"
        head = self.repo.change("Cargo.toml", manifest.read_text() + "\n[profile.dev]\ndebug = 1\n")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=True, packages=[], reason="global-input")

    def test_member_manifest_and_lock_formatting(self):
        path = self.repo.root / "crates/leaf/Cargo.toml"
        head = self.repo.change("crates/leaf/Cargo.toml", path.read_text() + '# comment\n')
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=False, packages=["leaf", "leaf-integration"], reason="package-change")
        lock = self.repo.root / "Cargo.lock"
        end = self.repo.change("Cargo.lock", lock.read_text() + "# comment\n")
        _, decision = self.repo.select(base=head, head=end)
        self.assert_decision(decision, full=False, packages=[], reason="package-change")

    def test_add_six_members_selects_only_import_and_removal_drops_dead_names(self):
        libraries = ["audit-core", "audit-postgres", "ledger", "ledger-postgres"]
        suites = ["audit-postgres-integration", "ledger-postgres-integration"]
        workspace = self.repo.root / "Cargo.toml"
        old_manifest = workspace.read_text()
        paths = [f"crates/{name}" for name in libraries] + [f"tests/{name}" for name in suites]
        for name, path in zip(libraries + suites, paths):
            self.repo._package(path, name, dependencies={"core": "../../crates/core"})
        workspace.write_text(old_manifest.replace("members = [", "members = [" +
                             "".join(f'\n  "{path}",' for path in paths)) +
                             '\n[workspace.dependencies]\naudit-core = { path = "crates/audit-core" }\n')
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=self.repo.root, check=True)
        added = self.repo.commit("import four libraries and two integration packages")
        _, decision = self.repo.select(head=added)
        self.assert_decision(decision, full=False, packages=sorted(libraries + suites), reason="package-change")
        self.repo.git("revert", "--no-edit", added)
        _, decision = self.repo.select(base=added)
        self.assert_decision(decision, full=False, packages=[], reason="package-change")

    def test_inherited_target_dependency_selects_its_consumers(self):
        manifest = self.repo.root / "Cargo.toml"
        manifest.write_text(manifest.read_text() + '\n[workspace.dependencies]\ncore = { path = "crates/core" }\n')
        leaf = self.repo.root / "crates/leaf/Cargo.toml"
        leaf.write_text(leaf.read_text().replace('[dependencies]', """[target.'cfg(unix)'.dependencies]""")
                        .replace('core = { path = "../core" }', "core.workspace = true"))
        base = self.repo.commit("inherit core for one target")
        head = self.repo.change("Cargo.toml", manifest.read_text().replace(
            'path = "crates/core" }', 'path = "crates/core", default-features = false }'))
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf", "leaf-integration"], reason="package-change")

    def test_lock_only_repin_selects_transitive_consumers(self):
        with tempfile.TemporaryDirectory() as temp:
            remote = Path(temp).resolve()
            def commit_version(value):
                (remote / "src/lib.rs").write_text(f"pub const VALUE: u8 = {value};\n")
                subprocess.run(["/usr/bin/git", "add", "."], cwd=remote, check=True)
                subprocess.run(["/usr/bin/git", "-c", "user.name=CI", "-c", "user.email=ci@test.invalid",
                                "commit", "-qm", "update"], cwd=remote, check=True)
            subprocess.run(["/usr/bin/git", "init", "-q"], cwd=remote, check=True)
            (remote / "Cargo.toml").write_text('[package]\nname="external"\nversion="0.1.0"\nedition="2024"\n')
            (remote / "src").mkdir()
            commit_version(1)
            member = self.repo.root / "crates/leaf/Cargo.toml"
            member.write_text(member.read_text() + f'external = {{ git = "{remote.as_uri()}" }}\n')
            def update():
                subprocess.run(["cargo", "update", "-q"], cwd=self.repo.root, check=True)
            update()
            base = self.repo.commit("pin external dependency")
            commit_version(2)
            update()
            head = self.repo.commit("repin external at same version")
            _, decision = self.repo.select(base=base, head=head)
            self.assert_decision(decision, full=False, packages=["leaf", "leaf-integration"], reason="package-change")

    def test_shared_fixture_selects_literal_readers_on_either_side(self):
        fixture = "tests/fixtures/shared.rs"
        reader = "tests/leaf-integration/src/lib.rs"
        self.repo._write(reader, '#[path = "../../fixtures/shared.rs"] mod shared;\n')
        added = self.repo.change(fixture, "pub const VALUE: u8 = 1;\n")
        changed = self.repo.change(fixture, "pub const VALUE: u8 = 2;\n")
        self.repo._write(reader, 'pub struct Finished;\n')
        removed = self.repo.delete(fixture)
        for base, head in ((self.repo.base, added), (added, changed), (changed, removed)):
            _, decision = self.repo.select(base=base, head=head)
            self.assert_decision(decision, full=False, packages=["leaf-integration"], reason="package-change")

    def test_shared_fixture_change_ignores_homonymous_package_private_fixture(self):
        shared = "tests/fixtures/shared.rs"
        self.repo._write("tests/leaf-integration/src/lib.rs", 'include!("../../fixtures/shared.rs");\n')
        self.repo._write("tests/other-integration/src/lib.rs", 'include!("../fixtures/shared.rs");\n')
        self.repo._write("tests/other-integration/fixtures/shared.rs", "pub struct Private;\n")
        base = self.repo.change(shared, "pub struct Shared;\n")
        head = self.repo.change(shared, "pub struct Updated;\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf-integration"], reason="package-change")

    def test_fixture_with_literal_and_computed_readers_selects_both(self):
        fixture = "tests/fixtures/shared.rs"
        self.repo._write("tests/leaf-integration/src/lib.rs", 'include!("../../fixtures/shared.rs");\n')
        self.repo._write("tests/other-integration/src/lib.rs",
                         'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../", "fixtures/", "shared.rs"));\n')
        self.repo._write("crates/other/src/lib.rs",
                         'pub fn load(name: &str) { let _ = std::fs::read(format!("../tests/fixtures/{name}")); }\n')
        base = self.repo.change(fixture, "pub struct Shared;\n")
        head = self.repo.change(fixture, "pub struct Updated;\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf-integration", "other", "other-integration"],
                             reason="package-change")

    def test_multiline_literal_include_selects_the_shared_reader_only(self):
        fixture = "tests/fixtures/shared.txt"
        self.repo._write("tests/leaf-integration/src/lib.rs", '''
pub const SHARED: &[u8] = include_bytes!(
    "../../fixtures/shared.txt",
);
''')
        self.repo._write("tests/other-integration/src/lib.rs", '''
pub const PRIVATE: &str = include_str!(
    "../fixtures/shared.txt"
);
''')
        self.repo._write("tests/other-integration/fixtures/shared.txt", "private\n")
        base = self.repo.change(fixture, "shared\n")
        head = self.repo.change(fixture, "updated\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf-integration"], reason="package-change")

    def test_multiline_include_in_macro_keeps_the_expansion_site_reader(self):
        fixture = "tests/fixtures/shared.txt"
        self.repo._write("tests/leaf-integration/src/lib.rs",
                         'pub const SHARED: &str = include_str!("../../fixtures/shared.txt");\n')
        self.repo._write("tests/other-integration/src/lib.rs", '''
#[path = "nested/reader.rs"]
mod reader;
pub const SHARED: &[u8; 7] = reader::read_shared!();
''')
        self.repo._write("tests/other-integration/src/nested/reader.rs", '''
macro_rules! read_shared {
    () => { include_bytes!(
        "../../fixtures/shared.txt",
    ) };
}
pub(crate) use read_shared;
''')
        self.repo._write("tests/other-integration/fixtures/shared.txt", "private\n")
        base = self.repo.change(fixture, "shared\n")
        target = self.enterContext(tempfile.TemporaryDirectory())
        # Only the seven-byte shared file, relative to the invocation, type-checks.
        subprocess.run(["cargo", "check", "-q", "--locked", "--target-dir", target,
                        "-p", "other-integration"], cwd=self.repo.root, check=True)
        head = self.repo.change(fixture, "update\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf-integration", "other-integration"],
                             reason="package-change")

    def test_proc_macro_dependency_can_generate_a_shared_fixture_reader(self):
        fixture = "tests/fixtures/shared.txt"
        self.repo._package("crates/macro-input", "macro-input")
        self.repo._write("crates/macro-input/src/lib.rs", '''
pub const INPUT: &str = r#"include_bytes!(
    "../../fixtures/shared.txt",
)"#;
''')
        manifest = self.repo.root / "crates/other/Cargo.toml"
        manifest.write_text(manifest.read_text() + '''
[lib]
proc-macro = true

[dependencies]
macro-input = { path = "../macro-input" }
''')
        self.repo._write("crates/other/src/lib.rs", '''
use proc_macro::TokenStream;

#[proc_macro]
pub fn read_shared(_: TokenStream) -> TokenStream {
    macro_input::INPUT.parse().unwrap()
}
''')
        self.repo._write("tests/other-integration/src/lib.rs",
                         'pub const SHARED: &[u8; 7] = other::read_shared!();\n')
        self.repo._write("tests/leaf-integration/src/lib.rs",
                         'pub const SHARED: &str = include_str!("../../fixtures/shared.txt");\n')
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=self.repo.root, check=True)
        base = self.repo.change(fixture, "shared\n")
        target = self.enterContext(tempfile.TemporaryDirectory())
        subprocess.run(["cargo", "check", "-q", "--locked", "--target-dir", target,
                        "-p", "other-integration"], cwd=self.repo.root, check=True)
        head = self.repo.change(fixture, "update\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False,
                             packages=["leaf-integration", "macro-input", "other", "other-integration"],
                             reason="package-change")

    def test_inline_module_path_selects_reader_with_different_base_directory(self):
        fixture = "tests/fixtures/shared.rs"
        self.repo._write("tests/leaf-integration/src/lib.rs", 'include!("../../fixtures/shared.rs");\n')
        self.repo._write("tests/other-integration/src/inline/.keep", "")
        self.repo._write("tests/other-integration/src/lib.rs", """
mod inline {
    #[path = "../../../fixtures/shared.rs"] mod shared;
    pub use shared::Shared;
}
pub use inline::Shared;
""")
        base = self.repo.change(fixture, "pub struct Shared;\n")
        target = self.enterContext(tempfile.TemporaryDirectory())
        command = ["cargo", "check", "-q", "--locked", "--target-dir", target, "-p", "other-integration"]
        subprocess.run(command, cwd=self.repo.root, check=True)
        head = self.repo.change(fixture, "pub struct Replaced;\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf-integration", "other-integration"],
                             reason="package-change")
        failure = subprocess.run(command, cwd=self.repo.root, capture_output=True, text=True)
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("unresolved import", failure.stderr)

    def test_module_directory_with_dots_selects_both_fixture_readers(self):
        fixture = "tests/fixtures/cases.v1/shared.rs"
        self.repo._write("tests/leaf-integration/src/lib.rs", 'include!("../../fixtures/cases.v1/shared.rs");\n')
        self.repo._write("tests/other-integration/src/lib.rs", """
#[path = "../../fixtures/cases.v1"]
mod cases {
    pub mod shared;
}
pub use cases::shared::Original;
""")
        base = self.repo.change(fixture, "pub struct Original;\n")
        target = self.enterContext(tempfile.TemporaryDirectory())
        command = ["cargo", "check", "-q", "--locked", "--target-dir", target, "-p", "other-integration"]
        subprocess.run(command, cwd=self.repo.root, check=True)
        head = self.repo.change(fixture, "pub struct Replaced;\n")
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=False, packages=["leaf-integration", "other-integration"],
                             reason="package-change")
        result = subprocess.run(command, cwd=self.repo.root, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unresolved import", result.stderr)

    def test_shared_fixture_directory_alias_uses_the_compared_revision(self):
        fixture = "tests/fixtures/canonical/shared.rs"
        self.repo._write(fixture, "pub struct Original;\n")
        self.repo._write("tests/leaf-integration/src/lib.rs", 'include!("../../fixtures/canonical/shared.rs");\n')
        # This reader spells neither the canonical input name nor its directory in its path attribute.
        self.repo._write("tests/other-integration/src/lib.rs", """
#[path = "../support/compat"]
mod cases { pub mod shared; }
pub use cases::shared::Original;
""")
        link = self.repo.root / "tests/other-integration/support/compat"
        link.parent.mkdir()
        link.symlink_to("../../fixtures/canonical", target_is_directory=True)
        (self.repo.root / "unrelated-link").symlink_to("README.md")
        base = self.repo.commit("two readers including a committed directory alias")
        target = self.enterContext(tempfile.TemporaryDirectory())
        command = ["cargo", "check", "-q", "--locked", "--target-dir", target, "-p", "other-integration"]
        subprocess.run(command, cwd=self.repo.root, check=True)
        head = self.repo.change(fixture, "pub struct Replaced;\n")
        failure = subprocess.run(command, cwd=self.repo.root, capture_output=True, text=True)
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("unresolved import", failure.stderr)
        link.unlink()
        self.repo._write("tests/other-integration/src/lib.rs", "pub struct Other;\n")
        without_alias = self.repo.commit("remove the directory alias")
        # HEAD now has only the unrelated symlink. The older input still had the alias.
        _, decision = self.repo.select(base=base, head=head)
        self.assert_decision(decision, full=True, packages=[], reason="shared-fixture-alias")
        end = self.repo.change(fixture, "pub struct ChangedAgain;\n")
        _, decision = self.repo.select(base=without_alias, head=end)
        self.assert_decision(decision, full=False, packages=["leaf-integration"], reason="package-change")

    def test_runner_cancellation_releases_query_descendant_lock(self):
        head = self.repo.change("crates/leaf/src/lib.rs", "pub struct Updated;\n")
        with tempfile.TemporaryDirectory() as temp:
            tools = Path(temp)
            cargo = tools / "cargo"
            waiter = tools / "waiter.py"
            waiter.write_text("import fcntl, os, sys, time\n"
                              "with open(sys.argv[1], 'w') as f:\n"
                              "    fcntl.flock(f, fcntl.LOCK_EX)\n"
                              "    f.write(str(os.getpid()))\n    f.flush()\n    time.sleep(30)\n")
            cargo.write_text(f"#!{sys.executable}\nimport os, subprocess, sys\n"
                             f"subprocess.run([sys.executable, {str(waiter)!r}, os.environ['TEST_LOCK']])\n")
            cargo.chmod(0o755)
            for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                with self.subTest(sig=sig):
                    lock = tools / f"{sig.name}.lock"
                    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
                               RSS_COMPILER_CACHE="off", RSS_TARGET_POOL_N="off", TEST_LOCK=str(lock))
                    cmd = [sys.executable, str(RSS_ROOT / "hack/ci-run.py"), "--",
                           *DEFAULT_SELECTOR, "--base", self.repo.base, "--head", head]
                    with subprocess.Popen(cmd, cwd=self.repo.root, env=env,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as runner:
                        try:
                            deadline = time.monotonic() + 10
                            while not (lock.exists() and lock.stat().st_size):
                                if runner.poll() is not None:
                                    self.fail(runner.communicate()[1].decode())
                                if time.monotonic() >= deadline:
                                    self.fail("query descendant did not acquire its lock")
                                time.sleep(0.02)
                            runner.send_signal(sig)
                            self.assertEqual(runner.wait(timeout=10), 128 + sig)
                            with lock.open() as f:
                                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            if runner.poll() is None:
                                runner.kill()

    def test_blocked_cargo_tree_returns_full_plan_and_releases_child_lock(self):
        member = self.repo.root / "crates/leaf/Cargo.toml"
        member.write_text(member.read_text().replace('version = "0.1.0"', 'version = "0.1.1"'))
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=self.repo.root, check=True)
        head = self.repo.commit("change a locked member")
        with tempfile.TemporaryDirectory() as temp:
            tools = Path(temp)
            lock = tools / "child.lock"
            cargo = tools / "cargo"
            waiter = tools / "wait.py"
            waiter.write_text("import fcntl, sys, time\n"
                              "with open(sys.argv[1], 'w') as f:\n"
                              "    fcntl.flock(f, fcntl.LOCK_EX)\n    time.sleep(60)\n")
            # The direct process and its child share the selector query's process group.
            cargo.write_text(f"#!{sys.executable}\nimport os, subprocess, sys\n"
                             "if sys.argv[1] == 'tree':\n"
                             f"    subprocess.run([sys.executable, {str(waiter)!r}, {str(lock)!r}])\n"
                             "else:\n"
                             f"    os.execv({shutil.which('cargo')!r}, sys.argv)\n")
            cargo.chmod(0o755)
            wrapper = tools / "run_selector.py"
            wrapper.write_text("import importlib.util\n"
                               f"spec = importlib.util.spec_from_file_location('impact', {DEFAULT_SELECTOR[1]!r})\n"
                               "impact = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(impact)\n"
                               "impact.QUERY_TIMEOUT_SECONDS = 2\nimpact.main()\n")
            with patch.dict(os.environ, CI_IMPACT_COMMAND=shlex.join([sys.executable, str(wrapper)])):
                _, decision = self.repo.select(head=head, environment={"PATH": str(tools) + os.pathsep + os.environ["PATH"]})
            self.assertTrue(decision["full"])
            self.assertEqual(decision["packages"], [])
            self.assertRegex(decision["reasons"][0], r"^cargo-tree-[\w-]+-timeout$")
            with lock.open() as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_snapshot_preserves_caller_head_index_and_files_under_git_hook_environment(self):
        member = self.repo.root / "crates/leaf/Cargo.toml"
        head = self.repo.change("crates/leaf/Cargo.toml", member.read_text() + "# committed\n")
        self.repo._write("README.md", "staged\n")
        self.repo.git("add", "README.md")
        self.repo._write("README.md", "working copy\n")
        def state():
            return (self.repo.git("symbolic-ref", "HEAD").stdout, self.repo.git("rev-parse", "HEAD").stdout,
                    self.repo.git("ls-files", "--stage").stdout, self.repo.git("diff").stdout,
                    self.repo.git("status", "--porcelain").stdout)
        before = state()
        for key, file in (("GIT_DIR", ".git"), ("GIT_INDEX_FILE", ".git/index")):
            with self.subTest(key=key):
                _, decision = self.repo.select(head=head, environment={key: str(self.repo.root / file)})
                self.assertEqual(state(), before)
                self.assert_decision(decision, full=False, packages=["leaf", "leaf-integration"],
                                     reason="package-change")

    def test_unattributed_fixture_fails_full(self):
        head = self.repo.change("tests/fixtures/unknown.rs", "pub struct Unknown;\n")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=True, packages=[], reason="unknown-fixture-owner")

    def test_actual_consumer_profiles(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = impact.ci_risk.declarations(RSS_ROOT, facts)
        cases = {
            "crates/observation-postgres/src/lib.rs": {"observation-postgres"},
            "crates/reconcile-postgres/src/lib.rs": {"reconcile-postgres"},
            "crates/device-command-postgres/src/lib.rs": {"device-command-postgres"},
            "crates/projection-postgres/src/lib.rs": {"observation-postgres", "projection-postgres"},
            "crates/transactional-messaging-postgres/migrations/install.sql": {
                "postgres", "webhook", "kafka", "mqtt", "archive", "device-command-postgres",
                "identity-postgres", "audit-postgres", "ledger-postgres", "reconcile-postgres"},
            "crates/identity-oidc/src/entra.rs": {"identity-oidc"},
            "crates/mqtt/src/outbox.rs": {"mqtt"},
            "crates/transactional-messaging-recovery-s3/src/lib.rs": {"archive"},
            "tests/archive-integration/tests/archive/versions.rs": {"archive"},
            "tests/mqtt-integration/tests/scenarios/outbox_wire.rs": {"mqtt"},
            "tests/mqtt-integration/tests/scenarios/restart.rs": {"mqtt"},
            "tests/mqtt-integration/tests/scenarios/worker_terminal.rs": {"mqtt"},
            "tests/webhook-integration/tests/postgres.rs": {"webhook"},
            "tests/identity-oidc-integration/tests/cases/jwks_rotation.rs": {"identity-oidc"},
        }
        events = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [("M", p) for p in cases], facts, groups, set(), events, old=False)
        for path, expected in cases.items():
            with self.subTest(path=path):
                actual = {e["affected_consumer"].removesuffix("-integration") for triggers in events.values()
                          for e in triggers if e["changed_input"] == path}
                self.assertEqual(actual, expected)
        mutation = "crates/transactional-messaging-postgres/src/recovery/mutation.rs"
        fixtures = "tests/fixtures/recovery_example.rs"
        more = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [("M", mutation), ("M", fixtures)], facts, groups, set(), more, old=False)
        pg_owner = "rss-transactional-messaging-postgres"
        self.assertEqual({groups[k]["id"] for k, rows in more.items()
                          if groups[k]["owner_package"] == pg_owner and groups[k]["consumer"] == "postgres-integration"
                          and any(e["changed_input"] == mutation for e in rows)},
                         {"pg.recovery.receipt", "pg.recovery.window"})
        self.assertTrue({"postgres-integration", "archive-integration"} <= {
            e["affected_consumer"] for rows in more.values() for e in rows if e["changed_input"] == fixtures})
        self.assertEqual({groups[k]["id"] for k, rows in events.items()
                          if any(e["changed_input"] == "tests/archive-integration/tests/archive/versions.rs" for e in rows)},
                         {"s3.archive.version"})
        messaging_schema = "crates/transactional-messaging-postgres/migrations/install.sql"
        audit_ledger_profiles = {
            (groups[key]["id"], tuple(groups[key]["features"]))
            for key, triggers in events.items()
            if groups[key]["owner_package"] in {"rss-audit-postgres", "rss-ledger-postgres"}
            and any(event["changed_input"] == messaging_schema for event in triggers)
        }
        self.assertEqual(audit_ledger_profiles, {
            ("audit.messaging", ("messaging",)),
            ("audit.messaging", ("ledger", "messaging")),
            ("ledger.messaging", ("messaging",)),
        })
        for source, expected in [('tests/mqtt-integration/tests/scenarios/outbox_wire.rs', {'mqtt.outbox-wire'}),
                                 ('tests/mqtt-integration/tests/scenarios/restart.rs', {'mqtt.restart'}),
                                 ('tests/mqtt-integration/tests/scenarios/worker_terminal.rs', {'mqtt.worker-terminal'}),
                                 ('tests/webhook-integration/tests/postgres.rs', {'webhook.postgres','webhook.examples'}),
                                 ('tests/identity-oidc-integration/tests/cases/jwks_rotation.rs', {'oidc.cache','oidc.jwks_rotation'})]:
            self.assertEqual({groups[k]['id'] for k, rows in events.items() if any(e['changed_input'] == source for e in rows)}, expected)
        self.assertTrue(any(groups[key]["id"] == "mqtt.examples" and any(e["changed_input"] == "crates/mqtt/src/outbox.rs" for e in rows)
                            for key, rows in events.items()))
        self.assertEqual({groups[key]["id"] for key, triggers in events.items() if any(e["changed_input"].endswith("/entra.rs")
                                                                          for e in triggers)}, {"oidc.cache", "oidc.entra", "oidc.jwks_rotation", "oidc.private_provider"})

    def test_observation_profiles_and_provider_inputs(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = {key: group for key, group in impact.ci_risk.declarations(RSS_ROOT, facts).items()
                  if group["owner_package"] == "rss-observation-postgres"}
        root = "crates/observation-postgres/"
        page = root + "src/projection/page.sql"
        local = root + "src/projection/local.rs"
        maintenance = root + "src/maintenance.rs"
        schema = root + "migrations/0001_create_observation.sql"
        receipt = "tests/observation-postgres-integration/tests/base/receipt.rs"
        bridge = "crates/projection-postgres/src/lib.rs"
        events = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [("M", p) for p in (page, local, maintenance, schema, receipt, bridge)],
                            facts, groups, set(), events, old=False)

        def matched(path, binary=None, role=None):
            return {groups[k]["id"].removeprefix("observation-postgres.") for k, rows in events.items()
                    if (binary is None or groups[k]["binary"] == binary)
                    and (role is None or groups[k]["role"] == role)
                    and any(r["changed_input"] == path for r in rows)}

        # A change to this declared module also probes the other profile archives.
        # A positive rustc reader in base excludes source and projection at execution.
        pipeline_spec = importlib.util.spec_from_file_location("pipeline", RSS_ROOT / "hack/ci-pipeline.py")
        pipeline = importlib.util.module_from_spec(pipeline_spec)
        pipeline_spec.loader.exec_module(pipeline)
        selected = []
        for key, group in groups.items():
            triggers = [e for e in events.get(key, []) if e["changed_input"] == receipt]
            selected.append(group | {"triggers": triggers, "selected": bool(triggers) and group["role"] in ("regular","scale"),
                                     "reason": "input-match"})
        plan = {"requested": "all()", "risk_groups": selected}
        runnable = []
        for binary in ("base", "source", "projection"):
            members = [g for g in selected if g["binary"] == binary]
            inventory = {(g["consumer"], g["consumer"]+"::"+binary, g["namespace"]+"::proof"): False for g in members}
            deps = {binary: {members[0]["source"]} | ({receipt} if binary=="base" else set())}
            rows = pipeline.archived_tests(plan, members, [], deps, inventory, [], known_sources={receipt})
            runnable.extend((r["binary"], r["name"]) for r in rows)
        self.assertEqual(runnable, [("observation-postgres-integration::base","receipt::proof")])
        self.assertEqual(matched(receipt, "base"), {"receipt"})
        self.assertEqual(matched(bridge, "source"), set())
        self.assertEqual(matched(bridge, "base"), set())
        self.assertTrue({"handoff", "consumer"} <= matched(bridge, "projection"))
        self.assertTrue({"source-page", "page-access"} <= matched(page))
        self.assertTrue({"handoff", "body-access"} <= matched(local))
        self.assertFalse(matched(local, "base", "scale"))
        self.assertTrue({"retirement", "source-floor", "retention-access"} <= matched(maintenance))
        self.assertEqual(matched(schema, role="scale"), {"retention-access", "page-access", "body-access"})

        profiles = {g["binary"]: g for g in groups.values()}
        for binary, expected in [("base", set()), ("source", {"projection"}),
                                 ("projection", {"projection", "projection-postgres"})]:
            tree = impact.consumer_tree(RSS_ROOT, profiles[binary])
            self.assertEqual(tree["rss-observation-postgres"] & {"projection", "projection-postgres"}, expected)
            self.assertEqual("rss-projection-postgres" in tree, binary == "projection")

    def test_clickhouse_inputs_select_independent_provider_risks(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = {key: g for key, g in impact.ci_risk.declarations(RSS_ROOT, facts).items()
                  if g["owner_package"] == "rss-timeseries-clickhouse"}
        owner = "crates/timeseries-clickhouse/"
        tests = "tests/timeseries-clickhouse-integration/tests/"
        regular = {g["id"] for g in groups.values() if g["role"] == "regular"}
        private = {
            owner + "src/write/reserve_summaries.sql": {"ch.late_write", "ch.publication"},
            owner + "src/capacity.rs": {"ch.resources"},
            owner + "src/projection.rs": {"ch.publication", "ch.ch_ack", "ch.crash", "ch.guard", "ch.late_write", "ch.snapshot"},
            owner + "src/write.rs": {"ch.publication", "ch.ch_ack", "ch.pg_ack", "ch.crash", "ch.guard", "ch.late_write", "ch.retention"},
            owner + "src/read.rs": {"ch.publication", "ch.snapshot", "ch.predecessor", "ch.retention", "ch.resources"},
            owner + "src/lifecycle.rs": {"ch.resources", "ch.permissions"},
            owner + "src/page.rs": {"ch.publication", "ch.late_write", "ch.snapshot", "ch.predecessor", "ch.resources"},
            tests + "crash_child/mod.rs": {"ch.crash"},
            owner + "src/transaction.rs": regular,
            owner + "migrations/0001_create_control.sql": regular,
            "crates/timeseries-postgres/src/prepare.rs": set(),
        }
        for old, status in [(True, "D"), (False, "A")]:
            events = {}
            impact.analyze_side(RSS_ROOT, "HEAD", [(status, p) for p in private], facts,
                                groups, set(), events, old=old)
            for path, expected in private.items():
                with self.subTest(path=path, old=old):
                    selected = {groups[k]["id"] for k, triggers in events.items()
                                if groups[k]["role"] == "regular" and any(
                                    row["changed_input"] == path for row in triggers)}
                    if path == tests + "crash_child/mod.rs":
                        # Another binary in the same test-only package is a potential reader.
                        expected = expected | {"timeseries-clickhouse.consumer"}
                        consumer = next(k for k, g in groups.items()
                                        if g["id"] == "timeseries-clickhouse.consumer")
                        evidence = [row["compiled_input"] for row in events[consumer]
                                    if row["changed_input"] == path]
                        self.assertEqual(evidence, ["" if old else path])
                    self.assertEqual(selected, expected)
        self.assertEqual({g["id"] for g in groups.values() if g["role"] == "scale"}, {"ch.scale"})
        self.assertEqual({g["id"] for g in groups.values() if g["role"] == "child"}, {"ch.crash_child"})

    def test_projection_private_shared_and_crash_inputs(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = impact.ci_risk.declarations(RSS_ROOT, facts)
        owner = "crates/projection-postgres/"
        cases = "tests/projection-postgres-integration/tests/cases/"
        batch, page = owner + "src/execution/batch.rs", owner + "src/journal_page.sql"
        schema, txn = owner + "migrations/install.sql", owner + "src/transaction.rs"
        worker, support = cases + "crash_worker.rs", "tests/fixtures/pg_roles.rs"
        events = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [("M", p) for p in (batch, page, schema, txn, worker, support)],
                            facts, groups, set(), events, old=False)

        def matches(path, role):
            return {groups[k]["id"] for k, rows in events.items() if groups[k]["role"] == role
                    and any(e["changed_input"] == path and not e["compiled_input"] for e in rows)}

        consumers = {"projection-postgres.consumer", "observation-postgres.consumer", "observation-postgres.handoff"}
        self.assertEqual(matches(batch, "regular"), consumers | {"projection.batch", "projection.ack_loss"})
        self.assertEqual(matches(page, "regular"), consumers | {"projection.journal_page", "projection.ack_loss"})
        self.assertEqual(matches(batch, "scale"), {"projection.batch_scale", "observation-postgres.body-access"})
        self.assertEqual(matches(page, "scale"), {"observation-postgres.body-access"})
        self.assertEqual(matches(worker, "regular"), {"projection.crash"})
        self.assertEqual(matches(worker, "child"), {"projection.crash_worker"})
        regular = {g["id"] for g in groups.values()
                   if g["owner_package"] == "rss-projection-postgres" and g["role"] == "regular"}
        for shared in (schema, txn):
            self.assertTrue(regular | consumers <= matches(shared, "regular"))
        self.assertTrue(any(e["changed_input"] == support and e["compiled_input"] ==
                            "tests/projection-postgres-integration/tests/pg.rs"
                            for rows in events.values() for e in rows))

    def test_reconcile_profiles_and_private_test_inputs(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = {k: g for k, g in impact.ci_risk.declarations(RSS_ROOT, facts).items()
                  if g["consumer"] == "reconcile-postgres-integration"}
        message_sql = "crates/transactional-messaging-postgres/migrations/install.sql"
        install = "crates/reconcile-postgres/migrations/install.sql"
        example = "crates/examples/src/reconcile.rs"
        scan = "tests/reconcile-postgres-integration/tests/base/scan.rs"
        bridge = "crates/reconcile-postgres/src/messaging.rs"
        shared = "crates/reconcile-postgres/src/transaction.rs"
        events = {}
        for old in (False, True):
            impact.analyze_side(RSS_ROOT, "HEAD", [("M", p) for p in (message_sql, install, example, scan, bridge, shared)],
                                facts, groups, set(), events, old=old)
        for side in ("base", "head"):
            self.assertEqual({groups[k]["id"] for k, rows in events.items()
                              if any(e["changed_input"] == bridge and e["side"] == side for e in rows)},
                             {"reconcile-postgres.messaging"})

        def selected(path, binary=None):
            return {(groups[k]["id"], tuple(groups[k]["features"])) for k, rows in events.items()
                    if (binary is None or groups[k]["binary"] == binary)
                    and any(e["changed_input"] == path for e in rows)}

        self.assertEqual(selected(message_sql), {("reconcile-postgres.messaging", ("messaging",))})
        self.assertEqual(selected(example), {("reconcile-postgres.consumer", ())})
        self.assertEqual(selected(scan, "reconcile_pg"), {("reconcile-postgres.scan", ())})
        self.assertEqual(selected(install), {(g["id"], tuple(g["features"])) for g in groups.values()})
        self.assertEqual(selected(shared), selected(install))

    def test_timeseries_provider_inputs_cover_their_actual_risks(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = impact.ci_risk.declarations(RSS_ROOT, facts)
        adapter = "crates/timeseries-postgres/"
        prepare = adapter + "src/prepare.rs"
        native = adapter + "src/maintain/native.rs"
        txn = adapter + "src/transaction.rs"
        query = adapter + "src/read/query.rs"
        write = adapter + "src/write.rs"
        fold = adapter + "src/maintain/recompute.rs"
        shared = "tests/fixtures/timeseries_store.rs"
        events = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [("M", p) for p in (prepare, native, txn, write, fold, query, shared)],
                            facts, groups, set(), events, old=False)

        def risks(path, role):
            return {groups[key]["id"] for key, rows in events.items()
                    if groups[key]["role"] == role and any(row["changed_input"] == path for row in rows)}

        self.assertEqual(risks(prepare, "regular"), {
            "pg.capacity", "timescale.native-admission", "timescale.shared-isolation"})
        self.assertTrue({"pg.admission", "pg.settlement", "pg.capacity", "pg.rollup"} <= risks(write, "regular"))
        self.assertIn("pg.scale-invalidation", risks(fold, "scale"))
        self.assertTrue({"pg.pages", "pg.rollup", "pg.isolation", "pg.lifecycle"} <= risks(query, "regular"))
        self.assertIn("timescale.native-publication", risks(native, "regular"))
        self.assertNotIn("timescale.shared-isolation", risks(native, "regular"))
        self.assertFalse(risks(native, "scale"))
        self.assertIn("pg.pages", risks(txn, "regular"))
        self.assertIn("timescale.shared-isolation", risks(txn, "regular"))
        direct_readers = {(groups[key]["consumer"], row["compiled_input"]) for key, rows in events.items()
                          for row in rows if row["changed_input"] == shared and row["compiled_input"]}
        for package, target in [("timeseries-postgres-integration", "pg_storage"),
                                ("timeseries-timescaledb-integration", "timescale_storage")]:
            self.assertIn((package, f"tests/{package}/tests/{target}.rs"), direct_readers)

    def test_device_command_groups_follow_real_consumers_and_shared_inputs(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = {k: g for k, g in impact.ci_risk.declarations(RSS_ROOT, facts).items()
                  if g["consumer"] == "device-command-postgres-integration"}
        regular = {"access", "authority", "consumer", "direct", "inbox", "outbox", "recovery"}
        owner = "crates/device-command-postgres/"
        tests = "tests/device-command-postgres-integration/tests/"
        shared = regular | {"recovery-scale"}
        cases = {
            owner + "src/supersede.rs": {"authority", "consumer", "direct"},
            owner + "src/store.rs": shared,
            owner + "src/persistence.rs": shared,
            owner + "migrations/0001_create_device_command.sql": shared,
            "crates/transactional-messaging-postgres/src/transaction.rs": shared,
            tests + "suite.rs": shared,
            tests + "direct/mod.rs": {"direct"},
            tests + "examples/mod.rs": {"consumer"},
            tests + "support/publish.rs": {"inbox", "recovery", "recovery-scale"},
            tests + "support/volume.rs": {"recovery-scale"},
            tests + "recovery_scale/mod.rs": {"recovery-scale"},
            tests + "authority_cost/mod.rs": set(),
            "crates/timeseries/src/lib.rs": set(),
        }
        self.assertEqual({g["id"] for g in groups.values() if g["role"] == "measurement"},
                         {"device-command-postgres.authority-cost"})
        for status, old in [("M", False), ("D", True)]:
            events = {}
            impact.analyze_side(RSS_ROOT, "HEAD", [(status, p) for p in cases],
                                facts, groups, set(), events, old=old)
            for path, expected in cases.items():
                with self.subTest(path=path, old=old):
                    actual = {groups[k]["id"].removeprefix("device-command-postgres.")
                              for k, rows in events.items() if groups[k]["role"] != "measurement"
                              and any(e["changed_input"] == path for e in rows)}
                    self.assertEqual(actual, expected)

    def test_identity_pg_receipt_batch_and_fixture_trigger_boundaries(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        catalog = impact.ci_risk.declarations(RSS_ROOT, facts)
        groups = {k: g for k, g in catalog.items() if g['consumer'] == 'identity-postgres-integration'}
        plain = {g['id'] for g in groups.values() if not g['features']}
        ledger = {'identity.ledger_provision'}
        owner = 'crates/identity-postgres/'
        consumer = 'tests/identity-postgres-integration/'
        cases = {
            owner + 'src/profiles/replay_receipt.sql': {'identity.receipts'} | ledger,
            owner + 'src/federation.rs': plain | ledger,
            owner + 'src/transaction.rs': plain | ledger,
            owner + 'migrations/0001_authority.sql': plain | ledger,
            consumer + 'tests/cases/federation_scale.rs': {'identity.federation_scale'} | ledger,
            consumer + 'tests/support/lock.rs': {'identity.sessions', 'identity.federation_batches', 'identity.receipts'} | ledger,
            'crates/identity-oidc/src/entra.rs': set(),
        }
        self.assertIn('identity.federation_scale', plain)
        events = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [('M', p) for p in cases], facts, groups, set(), events, old=False)
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual({groups[k]['id'] for k, rows in events.items()
                                  if any(e['changed_input'] == path for e in rows)}, expected)

    def test_saga_actual_profiles_and_independent_provider_risks(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = {k: g for k, g in impact.ci_risk.declarations(RSS_ROOT, facts).items()
                  if g["consumer"] == "saga-postgres-integration"}
        base = "tests/saga-postgres-integration/tests/"
        example = "crates/examples/src/saga/actions.rs"
        shared = "tests/saga-test-support/src/lib.rs"
        worker = base + "process/worker.rs"
        fencing = base + "cases/fencing.rs"
        schema = "crates/saga-postgres/migrations/install.sql"
        unrelated = "crates/identity-oidc/src/entra.rs"
        events = {}
        impact.analyze_side(RSS_ROOT, "HEAD", [("M", p) for p in (example, worker, fencing, schema, unrelated, shared)],
                            facts, groups, set(), events, old=False)

        def direct(path):
            # Entries with a compiled reader are refined by rustc dep-info in the archive.
            return {groups[key]["id"] for key, rows in events.items()
                    if any(row["changed_input"] == path and not row["compiled_input"] for row in rows)}

        self.assertEqual(direct(example), {"saga-postgres.consumer"})
        self.assertEqual(direct(fencing), {"saga-pg.fencing"})
        self.assertEqual(direct(worker), {"saga.process-recovery", "saga.process-child"})
        self.assertFalse(direct(unrelated))
        self.assertEqual(direct(shared), {g["id"] for g in groups.values() if g["binary"] != "suite"})
        selected, _ = impact.analyze_side(RSS_ROOT, "HEAD", [("M", shared)], facts, groups, set(), {}, old=False)
        self.assertEqual(selected, {"saga-test-support", "saga-postgres-integration"})
        self.assertEqual(direct(schema), {g["id"] for g in groups.values()})
        parent = next(g for g in groups.values() if g["id"] == "saga.process-recovery")
        child = next(g for g in groups.values() if g["id"] == "saga.process-child")
        self.assertEqual((parent["role"], child["role"]), ("regular", "child"))
        self.assertEqual(parent["features"], ["redis-effect"])
        self.assertEqual(parent["features"], child["features"])
        self.assertTrue(parent["owns_containers"])
        self.assertFalse(child["owns_containers"])
        self.assertEqual({g["role"] for g in groups.values() if g["binary"] == "saga_measure"}, {"measurement"})

    def test_scale_triggers_known_or_unknown_outbox_inputs(self):
        spec = importlib.util.spec_from_file_location("impact", RSS_ROOT / "hack/ci-impact.py")
        impact = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(impact)
        facts = impact.metadata(RSS_ROOT)
        groups = impact.ci_risk.declarations(RSS_ROOT, facts)
        owner = 'crates/transactional-messaging-postgres/'
        related = {'src/outbox.rs', 'src/new_storage_seam.rs'}
        unrelated = {'README.md', 'src/archive/mod.rs', 'src/dr.rs', 'src/recovery/mod.rs'}
        events = {}
        impact.analyze_side(RSS_ROOT, 'HEAD', [('M', owner + p) for p in related | unrelated],
                            facts, groups, set(), events, old=False)
        actual = {e['changed_input'] for k, rows in events.items()
                  if groups[k]['id'] == 'pg.outbox.partition-head' for e in rows}
        self.assertEqual(actual, {owner + p for p in related})

    def test_declared_target_move_and_exit(self):
        old = 'tests/leaf-integration/tests/provider.rs'
        new = 'tests/leaf-integration/tests/renamed.rs'
        declaration = '/* rss-ci\n[[risk_group]]\nid="leaf.provider"\nowner_package="leaf"\n*/\n'
        base = self.repo.change(old, declaration + '#[test] fn smoke() {}\n')
        head = self.repo.rename(old, new)
        _, plan = self.repo.select(base=base, head=head)
        group, = plan['risk_groups']
        self.assertEqual(group['binary'], 'renamed')
        self.assertEqual({(e['side'],e['changed_input']) for e in group['triggers']},
                         {('base',old), ('head',new)})
        removed = self.repo.change(new, '#[test] fn smoke() {}\n')
        result = subprocess.run([*selector_command(), '--base',head,'--head',removed],cwd=self.repo.root,
                                capture_output=True,text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing risk declaration', result.stderr)
        exited = self.repo.delete(new)
        _, plan = self.repo.select(base=head, head=exited)
        self.assertEqual(plan['risk_groups'], [])

    def test_unknown_add_and_delete_are_full(self) -> None:
        head = self.repo.change("unknown/source.rs")
        _, added = self.repo.select(head=head)
        self.assert_decision(added, full=True, packages=[], reason="unknown-path")

        repo = FixtureRepo()
        try:
            repo.change("orphan.txt")
            base = repo.git("rev-parse", "HEAD").stdout.strip()
            head = repo.delete("orphan.txt")
            _, deleted = repo.select(base=base, head=head)
            self.assert_decision(
                deleted, full=True, packages=[], reason="unowned-deletion"
            )
        finally:
            repo.close()

    def test_move_selects_both_owners_and_copy_only_the_destination(self):
        source = "crates/leaf/src/obsolete.rs"
        copied = self.repo.copy(source, "crates/other/src/copied.rs")
        _, decision = self.repo.select(head=copied)
        self.assert_decision(decision, full=False, packages=["other", "other-integration"], reason="package-change")
        moved = self.repo.rename(source, "crates/other/src/moved.rs")
        _, decision = self.repo.select(base=copied, head=moved)
        self.assert_decision(decision, full=False, packages=["leaf", "leaf-integration", "other", "other-integration"],
                             reason="package-change")

    def test_abnormal_type_change_is_full(self) -> None:
        target = self.repo.root / "crates/leaf/src/lib.rs"
        target.unlink()
        target.symlink_to("../../../README.md")
        head = self.repo.commit("type change leaf source")
        _, decision = self.repo.select(head=head)
        self.assert_decision(decision, full=True, packages=[], reason="diff-invalid")

    def test_invalid_base_fails_full_without_process_failure(self) -> None:
        _, decision = self.repo.select(base="missing-revision")
        self.assert_decision(decision, full=True, packages=[], reason="diff-unavailable")

    def test_metadata_process_failure_fails_full(self) -> None:
        head = self.repo.change("crates/leaf/src/lib.rs")
        empty_path = tempfile.mkdtemp(prefix="rss-ci-impact-empty-path-")
        try:
            _, decision = self.repo.select(head=head, environment={"PATH": empty_path})
        finally:
            shutil.rmtree(empty_path)
        self.assert_decision(
            decision,
            full=True,
            packages=[],
            reason="target-metadata-unavailable",
        )

    def test_missing_workspace_resolve_node_fails_full(self) -> None:
        head = self.repo.change("crates/leaf/src/lib.rs")
        document = json.loads(
            subprocess.run(
                ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
                cwd=self.repo.root,
                check=True,
                stdout=subprocess.PIPE,
                text=True,
            ).stdout
        )
        missing = document["workspace_members"][0]
        document["resolve"]["nodes"] = [
            node for node in document["resolve"]["nodes"] if node["id"] != missing
        ]
        fake_path = Path(tempfile.mkdtemp(prefix="rss-ci-impact-fake-cargo-"))
        try:
            metadata_path = fake_path / "metadata.json"
            metadata_path.write_text(json.dumps(document), encoding="utf-8")
            cargo = fake_path / "cargo"
            cargo.write_text(
                f"#!/bin/sh\nexec /bin/cat {shlex.quote(str(metadata_path))}\n",
                encoding="utf-8",
            )
            cargo.chmod(0o755)
            _, decision = self.repo.select(head=head, environment={"PATH": str(fake_path)})
        finally:
            shutil.rmtree(fake_path)
        self.assert_decision(
            decision, full=True, packages=[], reason="metadata-invalid"
        )


if __name__ == "__main__":
    unittest.main()
