#!/usr/bin/env python3
"""Daily upstream watch for pqbox (.github/workflows/upstream-watch.yml). Standard library only.

1. Runs `cargo audit` on Cargo.lock and `cargo deny check advisories`.
2. For every dependency pqbox-core pins exactly (`=x.y.z`), asks crates.io for the newest stable
   and pre-release versions, and flags a pinned pre-release that went stable (slh-dsa 0.2.0) and
   any newer stable release (a new ml-dsa or x-wing).
3. For every primitive in scripts/watch/candidates.toml, records the recent downloads, last
   release and repository of the current crate and its alternatives, and flags an alternative
   that overtakes the current crate in recent downloads, a current crate with no release in 12
   months, and any new HQC crate.
4. Writes a markdown report to ONE issue titled "Upstream watch report" (label upstream-watch),
   creating it if needed, and comments on it only when an alert appears that the previous report
   did not have. The alerts of the last report are kept in a hidden comment in the issue body.

Usage:
  scripts/watch/upstream_watch.py --dry-run     # print the report, touch nothing
  GITHUB_TOKEN=... GITHUB_REPOSITORY=owner/repo scripts/watch/upstream_watch.py
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USER_AGENT = "pqbox-upstream-watch (github.com/maxgfr/pqbox)"
ISSUE_TITLE = "Upstream watch report"
LABEL = "upstream-watch"
STATE_RE = re.compile(r"<!-- upstream-watch-state: (.*?) -->", re.S)
STALE_AFTER = dt.timedelta(days=365)


# --- semver ---------------------------------------------------------------------------------


@dataclass(frozen=True, order=False)
class Version:
    major: int
    minor: int
    patch: int
    pre: tuple = ()
    text: str = ""

    @classmethod
    def parse(cls, text: str) -> "Version | None":
        m = re.fullmatch(r"=?\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", text.strip())
        if not m:
            return None
        pre = tuple(int(p) if p.isdigit() else p for p in m.group(4).split(".")) if m.group(4) else ()
        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)), pre, text.strip().lstrip("=").strip())

    @property
    def is_pre(self) -> bool:
        return bool(self.pre)

    def key(self) -> tuple:
        # A release sorts after its pre-releases; numeric identifiers sort before alphanumeric ones.
        pre = tuple((0, p, "") if isinstance(p, int) else (1, 0, p) for p in self.pre)
        return (self.major, self.minor, self.patch, 0 if self.pre else 1, pre)

    def __lt__(self, other: "Version") -> bool:
        return self.key() < other.key()

    def __str__(self) -> str:
        return self.text


# --- crates.io ------------------------------------------------------------------------------


@dataclass
class Crate:
    name: str
    found: bool = False
    error: str = ""
    recent_downloads: int = 0
    repository: str = ""
    newest_stable: Version | None = None
    newest_pre: Version | None = None
    last_release: dt.datetime | None = None


class CratesIo:
    """A tiny crates.io client: one request per second at most, as the crawler policy asks."""

    def __init__(self) -> None:
        self.cache: dict[str, Crate] = {}
        self.last = 0.0

    def get_json(self, path: str) -> dict:
        wait = 1.0 - (time.monotonic() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        req = urllib.request.Request(f"https://crates.io/api/v1/{path}", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)

    def crate(self, name: str) -> Crate:
        if name in self.cache:
            return self.cache[name]
        info = Crate(name)
        try:
            data = self.get_json(f"crates/{urllib.parse.quote(name)}")
            info.found = True
            meta = data.get("crate", {})
            info.recent_downloads = int(meta.get("recent_downloads") or 0)
            info.repository = meta.get("repository") or ""
            for v in data.get("versions", []):
                if v.get("yanked"):
                    continue
                ver = Version.parse(v.get("num", ""))
                created = parse_time(v.get("created_at"))
                if created and (info.last_release is None or created > info.last_release):
                    info.last_release = created
                if ver is None:
                    continue
                if ver.is_pre:
                    if info.newest_pre is None or info.newest_pre < ver:
                        info.newest_pre = ver
                elif info.newest_stable is None or info.newest_stable < ver:
                    info.newest_stable = ver
        except urllib.error.HTTPError as e:
            info.error = "not on crates.io" if e.code == 404 else f"crates.io HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            info.error = f"crates.io: {e}"
        self.cache[name] = info
        return info

    def search(self, query: str) -> list[str]:
        names: list[str] = []
        try:
            data = self.get_json(f"crates?q={urllib.parse.quote(query)}&per_page=100")
            names = [c["name"] for c in data.get("crates", []) if query.lower() in c["name"].lower()]
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            print(f"warning: crates.io search for {query!r} failed: {e}", file=sys.stderr)
        return sorted(set(names))


def parse_time(text: str | None) -> dt.datetime | None:
    if not text:
        return None
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


# --- report ---------------------------------------------------------------------------------


@dataclass
class Alert:
    key: str  # stable identity, compared between runs
    text: str


@dataclass
class Report:
    sections: list[str] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    known_hqc: list[str] = field(default_factory=list)

    def alert(self, key: str, text: str) -> None:
        if all(a.key != key for a in self.alerts):
            self.alerts.append(Alert(key, text))


def md_link(url: str, text: str) -> str:
    return f"[{text}]({url})" if url else text


def fmt_date(d: dt.datetime | None) -> str:
    return d.date().isoformat() if d else "?"


def fmt_downloads(n: int) -> str:
    return f"{n:,}"


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)


def check_advisories(report: Report) -> None:
    lines = ["## Advisories", ""]
    # cargo audit: reads Cargo.lock and .cargo/audit.toml.
    if shutil.which("cargo-audit") is None:
        lines.append("- `cargo audit`: not installed, skipped.")
        report.alert("tool:cargo-audit", "`cargo audit` is not installed: advisories were not checked.")
    else:
        proc = run(["cargo", "audit", "--json"])
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            data = None
        if data is None:
            lines.append(f"- `cargo audit` failed: `{proc.stderr.strip()[-300:]}`")
            report.alert("tool:cargo-audit-failed", "`cargo audit` failed to run.")
        else:
            found = data.get("vulnerabilities", {}).get("list", [])
            warnings = [w for ws in (data.get("warnings") or {}).values() for w in (ws or [])]
            lines.append(f"- `cargo audit`: {len(found)} vulnerabilities, {len(warnings)} warnings.")
            for item in found + warnings:
                adv = item.get("advisory") or {}
                pkg = item.get("package") or {}
                aid = adv.get("id", item.get("kind", "?"))
                text = f"`{pkg.get('name')}` {pkg.get('version')}: {aid} {adv.get('title', item.get('kind', ''))}"
                lines.append(f"  - {text}")
                report.alert(f"audit:{aid}:{pkg.get('name')}:{pkg.get('version')}", f"cargo audit: {text}")
    # cargo deny: bench/compare is excluded by deny.toml.
    if shutil.which("cargo-deny") is None:
        lines.append("- `cargo deny check advisories`: not installed, skipped.")
        report.alert("tool:cargo-deny", "`cargo deny` is not installed: advisories were not checked.")
    else:
        proc = run(["cargo", "deny", "--format", "json", "check", "advisories"])
        problems = []
        for raw in proc.stderr.splitlines():
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            fields = msg.get("fields", {})
            if msg.get("type") != "diagnostic" or fields.get("severity") not in ("error", "warning"):
                continue
            adv = fields.get("advisory") or {}
            problems.append((adv.get("id") or fields.get("code", "?"), fields.get("message", "")))
        status = "passed" if proc.returncode == 0 else "FAILED"
        lines.append(f"- `cargo deny check advisories`: {status}, {len(problems)} findings.")
        for aid, text in problems:
            lines.append(f"  - {aid}: {text}")
            report.alert(f"deny:{aid}", f"cargo deny: {aid} {text}")
        if proc.returncode != 0 and not problems:
            report.alert("tool:cargo-deny-failed", "`cargo deny check advisories` failed.")
    report.sections.append("\n".join(lines))


def pinned_dependencies() -> list[tuple[str, Version]]:
    manifest = tomllib.loads((ROOT / "crates/pqbox-core/Cargo.toml").read_text())
    out = []
    for name, spec in manifest.get("dependencies", {}).items():
        req = spec if isinstance(spec, str) else spec.get("version", "")
        crate = name if isinstance(spec, str) else spec.get("package", name)
        if req.strip().startswith("="):
            ver = Version.parse(req)
            if ver:
                out.append((crate, ver))
    return sorted(out)


def check_pinned(report: Report, cio: CratesIo) -> None:
    lines = [
        "## Pinned dependencies of `pqbox`",
        "",
        "| Crate | Pinned | Newest stable | Newest pre-release | Last release | Status |",
        "|---|---|---|---|---|---|",
    ]
    for name, pinned in pinned_dependencies():
        c = cio.crate(name)
        if not c.found:
            lines.append(f"| `{name}` | {pinned} | | | | {c.error} |")
            report.alert(f"lookup:{name}", f"`{name}`: {c.error}")
            continue
        stable, pre = c.newest_stable, c.newest_pre
        status = "up to date"
        if pinned.is_pre and stable is not None and not stable < Version(pinned.major, pinned.minor, pinned.patch):
            status = f"**pre-release went stable: {stable}**"
            report.alert(
                f"stable:{name}:{stable}",
                f"`{name}`: pqbox pins the pre-release {pinned}, and {stable} is now a stable release.",
            )
        elif stable is not None and pinned < stable:
            status = f"**newer stable: {stable}**"
            report.alert(f"update:{name}:{stable}", f"`{name}`: {stable} is out (pqbox pins {pinned}).")
        elif pinned.is_pre and pre is not None and pinned < pre:
            status = f"**newer pre-release: {pre}**"
            report.alert(f"update:{name}:{pre}", f"`{name}`: {pre} is out (pqbox pins {pinned}).")
        if pre is not None and stable is not None and pre < stable:
            pre = None  # an old pre-release, superseded
        lines.append(
            f"| {md_link(c.repository, f'`{name}`')} | {pinned} | {stable or '-'} | {pre or '-'} "
            f"| {fmt_date(c.last_release)} | {status} |"
        )
    report.sections.append("\n".join(lines))


def check_candidates(report: Report, cio: CratesIo, previous_hqc: list[str] | None) -> None:
    config = tomllib.loads((ROOT / "scripts/watch/candidates.toml").read_text())
    general = set(config.get("general", []))
    now = dt.datetime.now(dt.timezone.utc)
    lines = [
        "## Alternatives by primitive",
        "",
        "Recent downloads are crates.io's count for the last 90 days. Whole libraries "
        f"({', '.join(f'`{g}`' for g in sorted(general))}) are listed but not compared.",
    ]
    for prim in config.get("primitive", []):
        current = prim.get("current") or []
        current = [current] if isinstance(current, str) else list(current)
        current = [c for c in current if c]
        names = current + [c for c in prim.get("candidates", []) if c not in current]
        if prim.get("search"):
            found = cio.search(prim["search"])
            known = set(previous_hqc if previous_hqc is not None else []) | set(prim.get("candidates", [])) | set(current)
            for name in found:
                if name not in names:
                    names.append(name)
                if previous_hqc is not None and name not in known:
                    report.alert(f"new:{prim['name']}:{name}", f"New {prim['name']} crate on crates.io: `{name}`.")
            report.known_hqc = sorted(set(found) | set(prim.get("candidates", [])) | set(current))
        lines += [
            "",
            f"### {prim['name']}",
            "",
            "| Crate | Role | Recent downloads | Newest | Last release | Repository |",
            "|---|---|---:|---|---|---|",
        ]
        crates = {n: cio.crate(n) for n in names}
        best_current = max((crates[c].recent_downloads for c in current if crates[c].found), default=None)
        for name in names:
            c = crates[name]
            role = "current" if name in current else ("library" if name in general else "alternative")
            if not c.found:
                lines.append(f"| `{name}` | {role} | | | | {c.error} |")
                continue
            newest = c.newest_stable or c.newest_pre
            notes = []
            if name in current and c.last_release and now - c.last_release > STALE_AFTER:
                notes.append("no release in 12 months")
                report.alert(
                    f"stale:{name}",
                    f"{prim['name']}: `{name}` (used by pqbox) has had no release since {fmt_date(c.last_release)}.",
                )
            if (
                role == "alternative"
                and best_current is not None
                and c.recent_downloads > best_current
            ):
                notes.append("overtakes the current crate")
                report.alert(
                    f"overtake:{prim['name']}:{name}",
                    f"{prim['name']}: `{name}` ({fmt_downloads(c.recent_downloads)} recent downloads) "
                    f"overtakes {', '.join(f'`{x}`' for x in current)} ({fmt_downloads(best_current)}).",
                )
            role_text = role + (f" ({'; '.join(notes)})" if notes else "")
            repo = md_link(c.repository, c.repository.removeprefix("https://")) if c.repository else "-"
            lines.append(
                f"| [`{name}`](https://crates.io/crates/{name}) | {role_text} | {fmt_downloads(c.recent_downloads)} "
                f"| {newest or '-'} | {fmt_date(c.last_release)} | {repo} |"
            )
    report.sections.append("\n".join(lines))


def render(report: Report, new_keys: set[str], repo: str) -> str:
    today = dt.date.today().isoformat()
    head = [
        f"# {ISSUE_TITLE}",
        "",
        f"Updated {today} by `scripts/watch/upstream_watch.py` "
        f"([workflow](https://github.com/{repo}/blob/main/.github/workflows/upstream-watch.yml)). "
        "This issue is rewritten every day; a comment is added only when a new alert appears.",
        "",
        "## Alerts",
        "",
    ]
    if report.alerts:
        head += [f"- {'**new** ' if a.key in new_keys else ''}{a.text}" for a in report.alerts]
    else:
        head.append("None.")
    state = json.dumps({"alerts": sorted(a.key for a in report.alerts), "hqc": report.known_hqc}, sort_keys=True)
    return "\n".join(head) + "\n\n" + "\n\n".join(report.sections) + f"\n\n<!-- upstream-watch-state: {state} -->\n"


# --- GitHub ---------------------------------------------------------------------------------


class GitHub:
    def __init__(self, repo: str, token: str) -> None:
        self.repo, self.token = repo, token

    def call(self, method: str, path: str, body: dict | None = None) -> object:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{self.repo}{path}",
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "User-Agent": USER_AGENT,
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read()
            return json.loads(text) if text else None

    def find_issue(self) -> dict | None:
        for issue in self.call("GET", f"/issues?state=all&labels={LABEL}&per_page=100") or []:
            if issue.get("title") == ISSUE_TITLE and "pull_request" not in issue:
                return issue
        return None

    def ensure_label(self) -> None:
        try:
            self.call("POST", "/labels", {"name": LABEL, "color": "0e8a16", "description": "Daily upstream watch"})
        except urllib.error.HTTPError as e:
            if e.code != 422:  # 422: it exists already
                raise


def previous_state(issue: dict | None) -> dict | None:
    if not issue:
        return None
    m = STATE_RE.search(issue.get("body") or "")
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="print the report instead of updating the issue")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "maxgfr/pqbox"))
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    gh = None if args.dry_run else GitHub(args.repo, token or "")
    if gh and not token:
        parser.error("GITHUB_TOKEN is required unless --dry-run")

    issue = gh.find_issue() if gh else None
    state = previous_state(issue)
    previous_alerts = set(state.get("alerts", [])) if state else set()
    # The first run records the HQC crates that exist; later runs flag the ones that appear.
    previous_hqc = state.get("hqc") if state else None

    report = Report()
    cio = CratesIo()
    check_advisories(report)
    check_pinned(report, cio)
    check_candidates(report, cio, previous_hqc)

    new_alerts = [a for a in report.alerts if a.key not in previous_alerts]
    body = render(report, {a.key for a in new_alerts}, args.repo)

    if gh is None:
        print(body)
        print(f"[dry run] {len(report.alerts)} alerts, {len(new_alerts)} new since the issue's last report", file=sys.stderr)
        return 0

    gh.ensure_label()
    if issue is None:
        issue = gh.call("POST", "/issues", {"title": ISSUE_TITLE, "body": body, "labels": [LABEL]})
        print(f"created issue #{issue['number']}")
    else:
        update = {"body": body}
        if issue.get("state") == "closed" and new_alerts:
            update["state"] = "open"
        gh.call("PATCH", f"/issues/{issue['number']}", update)
        print(f"updated issue #{issue['number']}")
        if new_alerts:
            comment = "New upstream alerts this week:\n\n" + "\n".join(f"- {a.text}" for a in new_alerts)
            gh.call("POST", f"/issues/{issue['number']}/comments", {"body": comment})
            print(f"commented: {len(new_alerts)} new alerts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
