"""Tests of scripts/watch/upstream_watch.py with a stub crates.io, cargo and GitHub: no network."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

SOURCE = Path(os.environ.get("PQBOX_ROOT", Path(__file__).resolve().parents[1]))
spec = importlib.util.spec_from_file_location("upstream_watch", SOURCE / "scripts/watch/upstream_watch.py")
assert spec and spec.loader
watch = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = watch  # dataclasses look their module up
spec.loader.exec_module(watch)

HQC = ["backbone-hqc", "hqc-kem", "hqc-rs", "pqcrypto-hqc"]
ADVISORY = {"advisory": {"id": "RUSTSEC-2026-0001", "title": "bad"}, "package": {"name": "p384", "version": "0.14.0"}}


class FakeGitHub:
    """Records the calls that change something; `pr` is the open report pull request."""

    pr = None
    text = ""  # the report on its branch

    def __init__(self, *_args):
        type(self).calls = []

    def open_pr(self):
        return self.pr

    def file_on_branch(self, _path):
        return ("sha", self.text) if self.text else (None, "")

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        return {"number": 7}

    def __getattr__(self, name):
        return lambda *args: self.calls.append((name, *args))


class WatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for path in ["crates/pqbox-core/Cargo.toml", "scripts/watch/candidates.toml"]:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(SOURCE / path, self.root / path)
        self.report = self.root / "docs/UPSTREAM_WATCH.md"
        self.report.parent.mkdir()
        self.hqc = list(HQC)
        # Alternatives have 1000: one of two current crates has more, the other less.
        self.downloads = {"chacha20poly1305": 9000, "aes-gcm": 100, "pqcrypto-hqc": 9000}
        self.versions = {"ml-dsa": "9.0.0"}  # an update to report
        self.missing: set[str] = set()  # answered with 404
        self.down: dict[str, Exception] = {}  # crate name, "search" or "*": how the request fails
        self.audit = json.dumps({"vulnerabilities": {"list": [ADVISORY]}, "warnings": {}})
        FakeGitHub.pr, FakeGitHub.text = None, ""

    def urlopen(self, request, timeout):
        del timeout
        path = request.full_url.removeprefix("https://crates.io/api/v1/")
        name = "search" if path.startswith("crates?") else path.removeprefix("crates/")
        failure = self.down.get(name) or self.down.get("*")
        if failure:
            raise failure
        if name in self.missing:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
        if name == "search":
            return io.BytesIO(json.dumps({"crates": [{"name": n} for n in self.hqc]}).encode())
        now = watch.dt.datetime.now(watch.dt.timezone.utc).isoformat()
        return io.BytesIO(json.dumps({
            "crate": {"recent_downloads": self.downloads.get(name, 1000), "repository": ""},
            "versions": [{"num": self.versions.get(name, "0.0.1"), "created_at": now}],
        }).encode())

    def cargo(self, command):
        output = self.audit if command[1] == "audit" else ""
        return subprocess.CompletedProcess(command, 0, output, "" if output else "could not fetch the database")

    def run_watch(self, *args, env=None):
        out, err = io.StringIO(), io.StringIO()
        with (mock.patch.object(watch, "ROOT", self.root), mock.patch.object(watch, "run", self.cargo),
              mock.patch.object(watch, "GitHub", FakeGitHub), mock.patch.object(watch.shutil, "which", lambda _: "/bin/x"),
              mock.patch.object(watch.time, "sleep"), mock.patch.object(watch.urllib.request, "urlopen", self.urlopen),
              mock.patch.object(sys, "argv", ["upstream_watch.py", *args]), mock.patch.dict(os.environ, env or {}),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = watch.main()
        return code, out.getvalue(), err.getvalue()

    def dry_run(self):
        code, out, err = self.run_watch("--dry-run")
        return code, watch.state_of(out), out, err

    def record(self):
        """A healthy run whose report becomes the one of main."""
        code, state, out, _ = self.dry_run()
        self.assertEqual(code, 0)
        self.report.write_text(out)
        return state

    def test_healthy_run(self):
        state = self.record()
        self.assertEqual(state["hqc"], HQC)
        self.assertEqual(state["alerts"], [
            "audit:RUSTSEC-2026-0001:p384:0.14.0", "overtake:HQC:pqcrypto-hqc", "update:ml-dsa:9.0.0"])
        code, again, out, err = self.dry_run()
        self.assertEqual((code, again), (0, state))
        self.assertIn("0 new and 0 gone", err)
        self.assertNotIn("Not checked", out)

    def test_search_outage_keeps_the_known_crates(self):
        state = self.record()
        failures = {
            "timeout": TimeoutError("timed out"),
            "refused": urllib.error.URLError("refused"),
            "HTTP 503": urllib.error.HTTPError("u", 503, "Unavailable", {}, None),
        }
        for name, failure in failures.items():
            with self.subTest(name):
                self.down = {"search": failure}
                code, during, out, err = self.dry_run()
                self.assertEqual(during, state)
                self.assertEqual(code, 1)
                self.assertIn("HQC: the crates.io search failed.", out)
                self.assertIn("a pull request would be skipped", err)
                # Even if that report were merged, the recovery finds nothing new.
                self.report.write_text(out)
                self.down = {}
                code, after, out, err = self.dry_run()
                self.assertEqual((code, after), (0, state))
                self.assertIn("0 new and 0 gone", err)

    def test_an_answer_without_results_is_an_outage(self):
        state = self.record()
        with mock.patch.object(self, "urlopen", lambda *_, **__: io.BytesIO(b'{"errors": [{"detail": "busy"}]}')):
            code, during, _, _ = self.dry_run()
        self.assertEqual((code, during), (1, state))

    def test_complete_outage_keeps_every_alert(self):
        state = self.record()
        self.down = {"*": TimeoutError("timed out")}
        self.audit = ""
        code, during, out, err = self.dry_run()
        self.assertEqual((code, during), (1, state))
        self.assertIn("`cargo audit` failed to run.", out)
        self.assertIn("0 new and 0 gone", err)

    def test_missing_current_crate_makes_no_false_comparison(self):
        state = self.record()
        # Without chacha20poly1305, libcrux-chacha20poly1305 would seem to overtake aes-gcm; without
        # hqc-kem, pqcrypto-hqc would no longer overtake anything.
        self.down = {n: TimeoutError("timed out") for n in ("chacha20poly1305", "hqc-kem")}
        code, during, _, _ = self.dry_run()
        self.assertEqual((code, during), (1, state))

    def test_first_run_with_a_failed_search_knows_nothing(self):
        self.down = {"search": TimeoutError("timed out")}
        code, state, out, _ = self.dry_run()
        self.assertEqual((code, state["hqc"]), (1, None))
        self.report.write_text(out)
        self.down = {}
        code, state, _, _ = self.dry_run()
        self.assertEqual((code, state["hqc"]), (0, HQC))
        self.assertFalse([a for a in state["alerts"] if a.startswith("new:")])

    def test_real_changes_are_still_reported(self):
        self.record()
        self.hqc.append("shiny-hqc")
        self.versions = {}
        self.missing = {"slh-dsa"}
        self.audit = json.dumps({"vulnerabilities": {"list": []}, "warnings": {}})
        code, state, _, err = self.dry_run()
        self.assertEqual(code, 0)
        self.assertEqual(state["alerts"], ["lookup:slh-dsa", "new:HQC:shiny-hqc", "overtake:HQC:pqcrypto-hqc"])
        self.assertIn("2 new and 2 gone", err)

    def publish(self):
        output = self.root / "output"
        output.write_text("")
        code, out, _ = self.run_watch(env={"GITHUB_TOKEN": "stub", "GITHUB_OUTPUT": str(output)})
        return code, out, output.read_text().splitlines()[-1]

    def test_an_outage_alone_touches_no_pull_request(self):
        self.record()
        self.down = {"search": TimeoutError("timed out"), "ml-dsa": TimeoutError("timed out")}
        for pr in [None, {"number": 3}]:
            with self.subTest(pr=pr):
                FakeGitHub.pr = pr
                code, _, output = self.publish()
                self.assertEqual((code, FakeGitHub.calls, output), (1, [], "pr="))
        # Without an outage, an open pull request with nothing left to propose is closed.
        self.down = {}
        self.assertEqual(self.publish()[0], 0)
        self.assertEqual([c[0] for c in FakeGitHub.calls], ["close_pr"])

    def test_a_new_alert_is_published_during_an_outage(self):
        self.record()
        self.down = {"search": TimeoutError("timed out")}
        self.versions["p384"] = "9.0.0"
        code, _, output = self.publish()
        self.assertEqual((code, output), (1, "pr=7"))
        body = next(c[2]["body"] for c in FakeGitHub.calls if c[:2] == ("POST", "/pulls"))
        self.assertIn("`p384`: 9.0.0 is out", body)
        self.assertIn("HQC: the crates.io search failed.", body)

    def committed(self):
        return next(c[2] for c in FakeGitHub.calls if c[0] == "commit_file")

    def test_an_outage_keeps_the_alerts_of_an_open_pull_request(self):
        self.record()
        self.hqc.append("shiny-hqc")
        self.publish()
        FakeGitHub.pr, FakeGitHub.text = {"number": 3}, self.committed()
        self.assertIn('"new:HQC:shiny-hqc"', FakeGitHub.text)
        # The search fails, and nothing else changes: the pull request is left alone.
        self.down = {"search": TimeoutError("timed out")}
        code, _, output = self.publish()
        self.assertEqual((code, FakeGitHub.calls, output), (1, [], "pr=3"))
        # Something else changes: the pull request is rewritten with both alerts.
        self.versions["p384"] = "9.0.0"
        self.publish()
        alerts = watch.state_of(self.committed())["alerts"]
        self.assertIn("new:HQC:shiny-hqc", alerts)
        self.assertIn("update:p384:9.0.0", alerts)
        # Merged as it is, it announces nothing twice once the search answers.
        self.report.write_text(self.committed())
        FakeGitHub.pr, FakeGitHub.text = None, ""
        self.down = {}
        self.assertIn("0 new and 0 gone", self.dry_run()[3])

    def test_a_report_of_an_outage_is_refreshed_once_every_source_answers(self):
        state = self.record()
        healthy = self.dry_run()[2]
        self.down = {"search": TimeoutError("timed out")}
        stale = self.dry_run()[2]
        self.assertEqual(watch.state_of(stale), state)
        self.report.write_text(stale)
        # Still down: nothing new to say.
        self.assertEqual((self.publish()[0], FakeGitHub.calls), (1, []))
        self.down = {}
        code, _, output = self.publish()
        self.assertEqual((code, output), (0, "pr=7"))
        self.assertEqual(self.committed(), healthy)
        # An open pull request that says the same outdated thing is rewritten too, once.
        FakeGitHub.pr, FakeGitHub.text = {"number": 3}, stale
        self.publish()
        self.assertEqual(self.committed(), healthy)
        FakeGitHub.text = healthy
        self.assertEqual((self.publish()[2], FakeGitHub.calls), ("pr=3", []))


if __name__ == "__main__":
    unittest.main()
