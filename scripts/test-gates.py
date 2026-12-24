"""Tests of the checks that guard a merge or a release: each must fail when it checked nothing, or
not everything. The scripts of the workflows run as they are in the YAML, with stub commands: no
build, no network, no release."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import tomllib
import unittest

# PQBOX_ROOT: another checkout to test (an older one, to see a new test fail).
ROOT = Path(os.environ.get("PQBOX_ROOT", Path(__file__).resolve().parents[1]))


def workflow_script(workflow: str, contains: str) -> str:
    """The one `run: |` script of a workflow that contains a given text."""
    text = (ROOT / ".github/workflows" / workflow).read_text()
    blocks = re.findall(r"^( *)(?:- )?run: \|\n((?:\1 +.*\n|\n)+)", text, re.M)
    found = [textwrap.dedent(body) for _, body in blocks if contains in body]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} scripts of {workflow} contain {contains!r}, expected 1")
    return found[0]


class Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.bin = self.tmp / "bin-stubs"
        self.bin.mkdir()

    def stub(self, path: Path | str, script: str) -> None:
        path = self.bin / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(script)
        path.chmod(0o755)

    def run_script(self, command: list, cwd: Path, umask: int = 0o022, **env: str) -> subprocess.CompletedProcess:
        environment = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp), "TMPDIR": str(self.tmp)}
        return subprocess.run(command, cwd=cwd, env=environment | env, umask=umask, text=True, timeout=120,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def step(self, script: str, cwd: Path, **env: str) -> subprocess.CompletedProcess:
        # GitHub runs a step without `shell:` with bash -e, without pipefail.
        return self.run_script(["bash", "--noprofile", "--norc", "-e", "-c", script], cwd,
                               RUNNER_TEMP=str(self.tmp), GITHUB_OUTPUT=str(self.tmp / "output"), **env)


VERSION = "1.4.1"
WHEELS = [f"pqbox-{VERSION}-cp310-abi3-{platform}.whl" for platform in (
    "macosx_10_12_x86_64", "macosx_11_0_arm64", "manylinux2014_aarch64.manylinux_2_17_aarch64",
    "manylinux2014_x86_64.manylinux_2_17_x86_64", "win_amd64")]
ARCHIVES = [f"pqbox-{VERSION}.tar.gz", f"pqbox-{VERSION}.tgz"]
BINARIES = [f"pqbox-{target}" for target in (
    "aarch64-apple-darwin", "aarch64-unknown-linux-gnu", "x86_64-apple-darwin", "x86_64-unknown-linux-gnu")]


class ReleaseTests(Sandbox):
    def check(self, listed: list[str], attached: list[str], changed: str = "") -> subprocess.CompletedProcess:
        """Runs the check of the publish job on a release with these files."""
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        assets = work / "assets"
        assets.mkdir()
        for name in attached:
            (assets / name).write_text(name if name != changed else "something else")
        sums = "".join(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n" for name in listed)
        (assets / "SHA256SUMS").write_text(sums)
        self.stub("gh", """#!/usr/bin/env bash
case "$1 $2" in
  "api "*compare*) echo ahead ;;
  "api "*) ;;
  "release view") echo false ;;
  "release download") cp "$ASSETS"/*.whl "$ASSETS"/*.tar.gz "$ASSETS"/*.tgz "$ASSETS"/SHA256SUMS . 2>/dev/null || true ;;
  "attestation verify") ;;
  *) echo "unexpected: gh $*" >&2; exit 9 ;;
esac
""")
        return self.step(workflow_script("release.yml", "gh release download"), work, ASSETS=str(assets),
                         TAG=f"v{VERSION}", GITHUB_REPOSITORY="o/r")

    def test_complete_release_is_published(self):
        everything = BINARIES + WHEELS + ARCHIVES
        out = self.check(everything, everything)
        self.assertEqual(out.returncode, 0, out.stdout)
        self.assertEqual((self.tmp / "output").read_text(), f"tag=v{VERSION}\n")

    def test_partial_release_is_refused(self):
        everything = BINARIES + WHEELS + ARCHIVES
        cases = {f"without {name}": (everything, [n for n in everything if n != name])
                 for name in WHEELS + ARCHIVES}
        # A partial release whose SHA256SUMS is just as partial.
        cases |= {f"never built {name}": ([n for n in everything if n != name],) * 2 for name in WHEELS}
        cases["one wheel of five"] = (everything, WHEELS[:1] + ARCHIVES)
        twice = WHEELS[-1].replace("cp310", "cp311")
        cases["one platform twice"] = ([*everything, twice],) * 2
        unknown = f"pqbox-{VERSION}-cp310-abi3-musllinux_1_2_x86_64.whl"
        cases["one platform for another"] = ([*everything[:-3], unknown, *ARCHIVES],) * 2
        for name, (listed, attached) in cases.items():
            with self.subTest(name):
                out = self.check(listed, attached)
                self.assertNotEqual(out.returncode, 0, out.stdout)
                self.assertIn("Nothing was published", out.stdout)
                self.assertFalse((self.tmp / "output").exists())

    def test_changed_file_is_refused(self):
        everything = WHEELS + ARCHIVES
        for name in everything:
            with self.subTest(name):
                self.assertNotEqual(self.check(everything, everything, changed=name).returncode, 0)

    def test_release_needs_every_wheel(self):
        """The job that makes the release: four binaries and five wheels, or none is made."""
        for wheels, code in [(WHEELS, 0), (WHEELS[1:], 1), ([], 1)]:
            with self.subTest(wheels=len(wheels)):
                work = Path(tempfile.mkdtemp(dir=self.tmp))
                for folder, names in [("bin", BINARIES), ("wheels", [*wheels, ARCHIVES[0]]), (".", [ARCHIVES[1]])]:
                    (work / folder).mkdir(exist_ok=True)
                    for name in names:
                        (work / folder / name).write_text(name)
                out = self.step(workflow_script("release.yml", "} > SHA256SUMS"), work)
                self.assertEqual(out.returncode, code, out.stdout)


class ReleaseCommitTests(Sandbox):
    def commit(self, refused: int, reason: str) -> tuple[subprocess.CompletedProcess, int]:
        """Runs scripts/release-commit.sh with a main that refuses the commit so many times."""
        tries = self.tmp / "tries"
        tries.write_text("")
        self.stub("git", '#!/usr/bin/env bash\n[[ "$1" != rev-parse ]] || echo 1111111\n')
        self.stub("gh", """#!/usr/bin/env bash
case "$*" in
  *graphql*) echo '{"data":{"createCommitOnBranch":{"commit":{"oid":"2222222","url":"u"}}}}' ;;
  *rules/branches*) echo "Rust" ;;
  *"PATCH "*heads/main*)
    echo try >> "$TRIES"
    [[ $(wc -l < "$TRIES") -gt $REFUSED ]] || { echo "$REASON" >&2; exit 1; } ;;
esac
""")
        out = self.run_script(["bash", str(ROOT / "scripts/release-commit.sh"), VERSION], self.tmp,
                              GITHUB_TOKEN="t", GITHUB_REPOSITORY="o/r", RELEASE_RETRY_SECONDS="0",
                              TRIES=str(tries), REFUSED=str(refused), REASON=reason)
        return out, len(tries.read_text().splitlines())

    def test_a_status_the_ruleset_does_not_see_yet_is_waited_for(self):
        late = 'Required status check "Rust (fmt, clippy, tests)" is expected. (HTTP 422)'
        out, tries = self.commit(2, late)
        self.assertEqual((out.returncode, tries), (0, 3), out.stdout)
        out, tries = self.commit(99, late)
        self.assertEqual((out.returncode, tries), (1, 6), out.stdout)

    def test_a_main_that_moved_is_not_tried_again(self):
        out, tries = self.commit(99, "Update is not a fast forward (HTTP 422)")
        self.assertEqual((out.returncode, tries), (1, 1), out.stdout)


class CiTests(Sandbox):
    def fuzz(self, listing: str, runs: int = 500) -> tuple[subprocess.CompletedProcess, list[str]]:
        """Runs the fuzz step; returns the targets that were fuzzed too."""
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        fuzz = work / "crates/pqbox-core/fuzz"
        fuzz.mkdir(parents=True)
        (work / "Cargo.lock").write_text("")
        self.stub("cargo", f"""#!/usr/bin/env bash
case "$3" in
  list) {listing} ;;
  build) ;;
  run) echo "$7" >> "$FUZZED"; echo "stat::number_of_executed_units: {runs}" ;;
esac
""")
        done = work / "fuzzed"
        done.write_text("")
        out = self.step(workflow_script("ci.yml", "cargo +nightly fuzz list"), fuzz, FUZZED=str(done),
                        FUZZ_TARGET="x86_64-unknown-linux-gnu", MIN_RUNS="50")
        return out, done.read_text().split()

    def test_fuzz_runs_every_target(self):
        out, fuzzed = self.fuzz("echo open; echo verify")
        self.assertEqual((out.returncode, fuzzed), (0, ["open", "verify"]), out.stdout)

    def test_fuzz_fails_without_targets(self):
        for listing in ["exit 42", "true", "echo", "echo open; exit 42"]:
            with self.subTest(listing):
                out, fuzzed = self.fuzz(listing)
                self.assertNotEqual(out.returncode, 0, out.stdout)
                self.assertEqual(fuzzed, [])

    def test_fuzz_fails_when_a_target_hardly_runs(self):
        self.assertEqual(self.fuzz("echo open", runs=3)[0].returncode, 1)

    def test_dependency_trees_fail_with_cargo(self):
        script = workflow_script("ci.yml", 'check suite-xwing "')
        for tree, code in [("echo 'pqbox v1.4.1'", 0), ("exit 42", 1), ("echo 'ml-kem v0.3.7'", 1)]:
            with self.subTest(tree):
                self.stub("cargo", f"#!/usr/bin/env bash\n{tree}\n")
                self.assertEqual(self.step(script, self.tmp).returncode != 0, code != 0)

    def test_benchmarks_fail_when_nothing_is_measured(self):
        script = workflow_script("ci.yml", "-- $COMPARE")
        for output, code in [
            ("Instructions:     123|100   (+23%)", 0),
            (r"\033[1mInstructions:\033[0m     \033[32m123\033[0m|100", 0),
            ("Instructions:       0|0", 1),
            ("running 0 tests", 1),
        ]:
            with self.subTest(output):
                self.stub("cargo", f"#!/usr/bin/env bash\nprintf '%b\\n' '{output}'\n")
                self.assertEqual(self.step(script, self.tmp, COMPARE="").returncode, code)


# The three tools of scripts/interop.sh as one script: a "signature" is the message itself.
FAKE_TOOL = r"""#!/usr/bin/env bash
tool=$1 command=$2; shift 2
files=() output=
while [ $# -gt 0 ]; do
  case "$1" in
    --to | --key | -i | --sig) files+=("$2"); shift ;;
    -o) output=$2; shift ;;
    --suite | --allow-suite) shift ;;
    --raw | --force) ;;
    *) files+=("$1") ;;
  esac
  shift
done
reject() { eval "${REJECT:-echo BAD signature >&2; exit 1}"; }
case "$command" in
  keygen) prefix=${output:-${files[2]}}; echo key > "$prefix.pub"; echo key > "$prefix.sec" ;;
  seal | open | sign) cat "${files[1]}" > "${output:-${files[2]}}" ;;
  verify)
    if [ "$tool" = rust ]; then message=${files[2]} sig=${files[1]}; else message=${files[1]} sig=${files[2]}; fi
    if [ "${BROKEN:-$tool}" != "$tool" ]; then REJECT=; fi
    cmp -s "$message" "$sig" || reject ;;
  derive-key)
    if [ "${files[2]}" = 256 ]; then echo 8b34e4a5888ab048e962c074a314d5454f4f25bd88abe8e3d021388672c1d1a4; exit; fi
    eval "${DERIVE:-printf 'ab%.0s' \$(seq 48)}" ;;
esac
"""


class InteropTests(Sandbox):
    def interop(self, **env: str) -> subprocess.CompletedProcess:
        repo = Path(tempfile.mkdtemp(dir=self.tmp))
        (repo / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/interop.sh", repo / "scripts/interop.sh")
        self.stub("fake", FAKE_TOOL)
        self.stub(repo / "target/release/pqbox", '#!/bin/sh\nexec fake rust "$@"\n')
        self.stub(repo / "crates/pqbox-py/.venv/bin/python", '#!/bin/sh\nshift; exec fake py "$@"\n')
        self.stub("node", '#!/bin/sh\nshift; exec fake js "$@"\n')
        return self.run_script(["bash", str(repo / "scripts/interop.sh"), "--no-build", "pqbox-max"], repo, **env)

    def test_every_check_passes(self):
        out = self.interop()
        self.assertEqual(out.returncode, 0, out.stdout)
        self.assertIn("interop: 84 checks passed", out.stdout)

    def test_an_error_is_not_a_refusal(self):
        for tool in ["rust", "py", "js"]:
            for name, reject in {
                "exit 2": "exit 2", "exit 2 with the words": "echo BAD signature >&2; exit 2", "crash": "exit 139",
                "exit 1 for another reason": "echo 'Traceback: no module' >&2; exit 1", "silent exit 1": "exit 1",
                "accepted": "exit 0",
            }.items():
                with self.subTest(f"{tool}: {name}"):
                    out = self.interop(BROKEN=tool, REJECT=reject)
                    self.assertEqual(out.returncode, 1, out.stdout)
                    self.assertIn(f"verify={tool} did not refuse", out.stdout)

    def test_derived_keys_have_the_right_size(self):
        for name, derive in {"nothing": "true", "short": "echo abab", "words": "echo no such option"}.items():
            with self.subTest(name):
                out = self.interop(DERIVE=derive)
                self.assertEqual(out.returncode, 1, out.stdout)
                self.assertIn("is not a 48-byte key", out.stdout)


class InteropHelperTests(Sandbox):
    """scripts/interop/py_tool.py and js_tool.mjs over stub bindings."""

    def helper(self, tool: str, *args: str, umask: int = 0o022) -> subprocess.CompletedProcess:
        if tool == "py":
            (self.tmp / "pqbox.py").write_text(textwrap.dedent("""
                class PqboxError(ValueError): pass
                def kem_keygen(suite): return b"public", b"secret"
                sign_keygen = kem_keygen
                def open(key, data, allow_suites): return b"plaintext"
                def verify(key, message, signature, allow_suites):
                    if signature == b"malformed": raise PqboxError("InvalidLength")
                    return signature == message
            """))
            command = ["python3", str(ROOT / "scripts/interop/py_tool.py")]
        else:
            repo = self.tmp / "js"
            dist = repo / "packages/pqbox-js/dist"
            dist.mkdir(parents=True, exist_ok=True)
            (repo / "scripts/interop").mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / "scripts/interop/js_tool.mjs", repo / "scripts/interop/js_tool.mjs")
            (dist / "package.json").write_text('{"type": "module"}')
            (dist / "index.js").write_text(textwrap.dedent("""
                export class PqboxError extends Error { code = "InvalidLength"; }
                const bytes = (s) => new TextEncoder().encode(s), text = (b) => new TextDecoder().decode(b);
                export const kemKeygen = () => ({ publicKey: bytes("public"), secretKey: bytes("secret") });
                export const signKeygen = kemKeygen, open = () => bytes("plaintext");
                export function verify(_key, message, signature) {
                  if (text(signature) === "malformed") throw new PqboxError("bad length");
                  return text(signature) === text(message);
                }
            """))
            command = ["node", str(repo / "scripts/interop/js_tool.mjs")]
        return self.run_script([*command, *args], self.work, umask=umask, PYTHONPATH=str(self.tmp),
                               PYTHONDONTWRITEBYTECODE="1")

    def setUp(self):
        super().setUp()
        self.work = self.tmp / "work"
        self.work.mkdir()

    def test_secrets_are_private(self):
        for tool in ["py", "js"]:
            for umask in [0o000, 0o022, 0o277]:
                for existing in [False, True]:
                    with self.subTest(tool=tool, umask=oct(umask), existing=existing):
                        shutil.rmtree(self.work)
                        self.work.mkdir()
                        (self.work / "in").write_text("x")
                        if existing:
                            for name in ["k.sec", "plain"]:
                                (self.work / name).write_text("a longer previous content")
                                (self.work / name).chmod(0o644)
                        for args in [("keygen", "kem", "pqbox-max", "k"), ("open", "in", "in", "plain")]:
                            out = self.helper(tool, *args, umask=umask)
                            self.assertEqual(out.returncode, 0, out.stdout)
                        for name, content in [("k.sec", "secret"), ("plain", "plaintext")]:
                            path = self.work / name
                            self.assertEqual(oct(stat.S_IMODE(path.stat().st_mode)), "0o600", name)
                            self.assertEqual(path.read_text(), content)

    def test_verify_tells_a_bad_signature_from_an_error(self):
        for name in ["message", "malformed"]:
            (self.work / name).write_text(name)
        for tool in ["py", "js"]:
            for signature, code, said in [("message", 0, False), ("key", 1, True), ("malformed", 2, False), ("absent", None, False)]:
                with self.subTest(tool=tool, signature=signature):
                    (self.work / "key").write_text("other")
                    out = self.helper(tool, "verify", "key", "message", signature)
                    if code is not None:
                        self.assertEqual(out.returncode, code, out.stdout)
                    self.assertEqual("BAD signature" in out.stdout, said, out.stdout)


class DocumentationTests(unittest.TestCase):
    def test_toml_examples_parse(self):
        documents = [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *ROOT.glob("crates/*/README.md")]
        examples = [(d, m[1]) for d in documents for m in re.finditer(r"^```toml\n(.*?)^```$", d.read_text(), re.M | re.S)]
        self.assertGreaterEqual(len(examples), 1)
        for document, example in examples:
            with self.subTest(document=document.name, example=example):
                self.assertIn("pqbox", tomllib.loads(example)["dependencies"])


if __name__ == "__main__":
    unittest.main()
