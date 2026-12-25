import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("integration", Path(__file__).with_name("check-integration.py"))
assert spec and spec.loader
integration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integration)


class LockFileTests(unittest.TestCase):
    def parse(self, filename, data, producer=False):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / filename
            p.write_text(data)
            return integration.lock_versions(p, producer)

    def test_ecosystems(self):
        cases = [
            ("package-lock.json", json.dumps({
                "lockfileVersion": 3,
                "packages": {"node_modules/pqbox": {"version": "1.2.1"}}
            })),
            ("package-lock.json", json.dumps({
                "lockfileVersion": 1,
                "dependencies": {"other": {"version": "1.0.0",
                    "dependencies": {"pqbox": {"version": "1.2.1"}}}}
            })),
            ("pnpm-lock.yaml", "packages:\n  pqbox@1.2.1:\n"),
            ("pnpm-lock.yaml", "packages:\n  '/pqbox/1.2.1':\n"),
            ("pnpm-lock.yaml", "packages:\n  'pqbox@1.2.1(other@1.0.0)': {}\n"),
            ("bun.lock", '{"packages": {"pqbox": ["pqbox@1.2.1", "", {}],},}'),
            ("yarn.lock", '# yarn lockfile v1\npqbox@^1.2.0:\n  version "1.2.1"\n'),
            ("yarn.lock", '"pqbox@npm:^1.2.0, pqbox@npm:^1.2.1":\n  version: 1.2.1\n'),
            ("Cargo.lock", '[[package]]\nname = "pqbox"\nversion = "1.2.1"\n'),
            ("uv.lock", '[[package]]\nname = "pqbox"\nversion = "1.2.1"\n'),
            ("poetry.lock", '[[package]]\nname = "pqbox"\nversion = "1.2.1"\n'),
        ]
        for filename, data in cases:
            with self.subTest(filename=filename, data=data):
                self.assertEqual(self.parse(filename, data)["pqbox"], {(1, 2, 1)})

    def test_legacy_llm_detected(self):
        data = '{"packages": {"llm-connect": ["llm-connect@2.11.1", "", {}]}}'
        self.assertEqual(self.parse("bun.lock", data)["llm-connect"], {(2, 11, 1)})

    def test_llm_connect_producer_workspace(self):
        lock = {
            "workspaces": {"packages/llm-connect": {"name": "llm-connect"}},
            "packages": {
                "llm-connect": ["llm-connect@workspace:packages/llm-connect"],
                "pqbox": ["pqbox@1.2.1", "", {}],
            },
        }
        with self.assertRaises(ValueError):
            self.parse("bun.lock", json.dumps(lock))
        resolved = self.parse("bun.lock", json.dumps(lock), producer=True)
        self.assertEqual(resolved["pqbox"], {(1, 2, 1)})
        self.assertEqual(resolved["llm-connect"], set())
        lock["packages"]["nested/llm-connect"] = ["llm-connect@2.11.1", "", {}]
        self.assertEqual(self.parse("bun.lock", json.dumps(lock), producer=True)["llm-connect"], {(2, 11, 1)})
        lock["packages"]["pqbox"] = ["pqbox@workspace:packages/pqbox"]
        with self.assertRaises(ValueError):
            self.parse("bun.lock", json.dumps(lock), producer=True)

    def test_producer_requires_tracked_source_and_external_pqbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", tmp], check=True)
            source = repo / "packages/llm-connect"
            source.mkdir(parents=True)
            (source / "package.json").write_text('{"name": "llm-connect"}')
            (repo / "bun.lock").write_text(json.dumps({
                "workspaces": {"packages/llm-connect": {"name": "llm-connect"}},
                "packages": {"llm-connect": ["llm-connect@workspace:packages/llm-connect"]},
            }))
            subprocess.run(["git", "-C", tmp, "add", "bun.lock"], check=True)
            self.assertIn("tracked source package", integration.run(repo, {"pqbox"}, True)[0])
            subprocess.run(["git", "-C", tmp, "add", "packages"], check=True)
            self.assertIn("No locked pqbox version found", integration.run(repo, {"pqbox"}, True))

    def test_yarn_uses_resolved_version(self):
        data = 'pqbox@^1.0.0:\n  version "1.3.0"\n'
        self.assertEqual(self.parse("yarn.lock", data)["pqbox"], {(1, 3, 0)})

    def test_all_resolved_versions_are_detected(self):
        data = 'pqbox@^1.0.0:\n  version "1.1.0"\npqbox@^1.3.0:\n  version "1.3.0"\n'
        self.assertEqual(self.parse("yarn.lock", data)["pqbox"], {(1, 1, 0), (1, 3, 0)})

    def test_a_yarn_alias_named_like_the_package_is_another_package(self):
        for lock in ('"pqbox@npm:other@1.0.0":\n  version "1.0.0"\n', '"pqbox@npm:@scope/pqbox@^1.0.0":\n  version: 1.0.0\n'):
            with self.subTest(lock=lock):
                self.assertEqual(self.parse("yarn.lock", lock)["pqbox"], set())

    def test_a_file_name_that_is_not_utf8_does_not_stop_the_check(self):
        with mock.patch.object(integration.subprocess, "check_output", return_value=b"caf\xe9.txt\0Cargo.lock\0"):
            self.assertEqual([p.name for p in integration.files(Path("/repo"))], ["caf\udce9.txt", "Cargo.lock"])

    def test_scope_is_not_a_same_named_unscoped_package(self):
        data = json.dumps({"packages": {"node_modules/@other/pqbox": {"version": "1.3.0"}}})
        self.assertEqual(self.parse("package-lock.json", data)["pqbox"], set())

    def test_aliases_are_resolved(self):
        old, new = (1, 0, 0), (1, 4, 1)
        cases = [
            ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
                "pqbox": {"version": "1.4.1"}, "legacy": {"version": "npm:pqbox@1.0.0"}}})),
            ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
                "pqbox": {"version": "1.4.1"},
                "other": {"version": "1.0.0", "dependencies": {"@x/legacy": {"version": "npm:pqbox@1.0.0"}}}}})),
            ("npm-shrinkwrap.json", json.dumps({"lockfileVersion": 1, "dependencies": {
                "pqbox": {"version": "npm:pqbox@1.4.1"}, "legacy": {"version": "npm:pqbox@1.0.0"}}})),
            ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
                "node_modules/pqbox": {"version": "1.4.1"},
                "node_modules/legacy": {"name": "pqbox", "version": "1.0.0"}}})),
            ("bun.lock", '{"packages": {"pqbox": ["pqbox@1.4.1"], "legacy": ["pqbox@1.0.0"]}}'),
            ("pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      legacy:\n        specifier: npm:pqbox@1.0.0\n"
                "packages:\n  pqbox@1.4.1:\n  pqbox@1.0.0:\n"),
            ("yarn.lock", 'pqbox@^1.4.0:\n  version "1.4.1"\n"legacy@npm:pqbox@1.0.0":\n  version "1.0.0"\n'),
            ("yarn.lock", 'pqbox@^1.4.0:\n  version "1.4.1"\n"legacy@npm:pqbox":\n  version "1.0.0"\n'),
        ]
        for filename, data in cases:
            with self.subTest(filename=filename, data=data):
                self.assertEqual(self.parse(filename, data)["pqbox"], {old, new})

    def test_alias_named_pqbox_of_another_package(self):
        for alias in ["npm:other@1.4.1", "npm:@other/pqbox@1.4.1", "npm:pqbox-extra@1.4.1"]:
            lock = {"lockfileVersion": 1, "dependencies": {"pqbox": {"version": alias}}}
            with self.subTest(alias=alias):
                self.assertEqual(self.parse("package-lock.json", json.dumps(lock))["pqbox"], set())

    def test_alias_without_an_exact_version_is_refused(self):
        for alias in ["npm:pqbox", "npm:pqbox@latest", "npm:pqbox@^1.4.0"]:
            lock = {"lockfileVersion": 1, "dependencies": {"legacy": {"version": alias}}}
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                self.parse("package-lock.json", json.dumps(lock))

    def test_command_refuses_an_obsolete_alias(self):
        for filename in ["package-lock.json", "npm-shrinkwrap.json"]:
            for legacy, code in [("npm:pqbox@1.0.0", 1), ("npm:pqbox@1.4.1", 0)]:
                with self.subTest(filename=filename, legacy=legacy), tempfile.TemporaryDirectory() as tmp:
                    subprocess.run(["git", "init", "-q", tmp], check=True)
                    (Path(tmp) / filename).write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
                        "pqbox": {"version": "1.4.1"}, "legacy": {"version": legacy}}}))
                    subprocess.run(["git", "-C", tmp, "add", filename], check=True)
                    out = subprocess.run(
                        [sys.executable, integration.__file__, tmp, "--require-pqbox"], capture_output=True, text=True)
                    self.assertEqual(out.returncode, code, out.stdout + out.stderr)
                    if code:
                        self.assertIn(f"{filename}: pqbox 1.0.0 is outside the approved range", out.stderr)

    def test_missing_or_unrecognized_resolution(self):
        for filename, data in [
            ("package-lock.json", '{"packages": {"node_modules/pqbox": {"version": "file:local"}}}'),
            ("yarn.lock", 'pqbox@^1.2.1:\n'),
        ]:
            with self.subTest(filename=filename):
                with self.assertRaises(ValueError):
                    self.parse(filename, data)

    def test_run_checks_every_locked_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", tmp], check=True)
            (repo / "Cargo.lock").write_text(
                '[[package]]\nname = "pqbox"\nversion = "1.3.0"\n'
                '[[package]]\nname = "pqbox"\nversion = "1.1.0"\n'
            )
            subprocess.run(["git", "-C", tmp, "add", "Cargo.lock"], check=True)
            errors = integration.run(repo, {"pqbox"})
            self.assertEqual(len(errors), 1)
            self.assertIn("pqbox 1.1.0 is outside the approved range", errors[0])

    def test_refused_crates(self):
        cases = [
            ("Cargo.lock", "0.17.0", 1),
            ("Cargo.lock", "0.17.0-rc.23", 1),
            ("Cargo.lock", "0.17.1", 0),
            ("Cargo.lock", "0.16.9", 0),
            # python-ecdsa is another project, with its own 0.17.0.
            ("uv.lock", "0.17.0", 0),
        ]
        for filename, version, count in cases:
            with self.subTest(filename=filename, version=version), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                subprocess.run(["git", "init", "-q", tmp], check=True)
                (repo / filename).write_text(
                    '[[package]]\nname = "pqbox"\nversion = "1.4.1"\n'
                    f'[[package]]\nname = "ecdsa"\nversion = "{version}"\n'
                )
                subprocess.run(["git", "-C", tmp, "add", filename], check=True)
                errors = integration.run(repo, {"pqbox"})
                self.assertEqual(len(errors), count, errors)
                if count:
                    self.assertIn(f"{filename}: ecdsa {version} is refused", errors[0])


if __name__ == "__main__":
    unittest.main()
