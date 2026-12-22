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
4. Renders a markdown report for docs/UPSTREAM_WATCH.md. The alerts of a report are kept in a
   hidden comment at the end of that file; the copy committed on main is the reference.
5. When the alerts differ from main's report (an alert appeared or went away), resets the branch
   upstream-watch/report onto main, commits the new report there through the GitHub API (so
   GitHub signs the commit) and opens, or updates, ONE pull request from it. The workflow then
   enables auto-merge on it and approves its CI run. When the alerts match main's again, an
   open report pull request is closed. Download counts change every day: they alone never open
   a pull request.
6. A source that does not answer (crates.io, cargo audit, cargo deny) is not a change: the alerts it
   gave in main's report and the HQC crates known there are kept, the report lists what was not
   checked, and the exit code is 1.

Usage:
  scripts/watch/upstream_watch.py --dry-run     # print the report, touch no file or pull request
  GITHUB_TOKEN=... GITHUB_REPOSITORY=owner/repo scripts/watch/upstream_watch.py
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import http.client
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
REPORT_TITLE = "Upstream watch report"
UNCHECKED = "Not checked this time"
REPORT_PATH = "docs/UPSTREAM_WATCH.md"
BRANCH = "upstream-watch/report"
PR_TITLE = "chore(watch): update the upstream watch report"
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
    outage: bool = False  # crates.io did not answer: nothing is known, unlike a crate that is not there
    recent_downloads: int = 0
    repository: str = ""
    newest_stable: Version | None = None
    newest_pre: Version | None = None
    last_release: dt.datetime | None = None


# What a request raises when the server does not answer, or answers something unexpected.
OUTAGES = (OSError, http.client.HTTPException, ValueError, KeyError, TypeError)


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
            meta = data["crate"]
            info.recent_downloads = int(meta.get("recent_downloads") or 0)
            info.repository = meta.get("repository") or ""
            for v in data["versions"]:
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
            info.outage = e.code != 404
        except OUTAGES as e:
            info = Crate(name, error=f"crates.io: {e!r}", outage=True)
        self.cache[name] = info
        return info

    def search(self, query: str) -> list[str] | None:
        """The crates whose name contains `query`; None when crates.io does not answer."""
        try:
            data = self.get_json(f"crates?q={urllib.parse.quote(query)}&per_page=100")
            return sorted({c["name"] for c in data["crates"] if query.lower() in c["name"].lower()})
        except OUTAGES as e:
            print(f"warning: crates.io search for {query!r} failed: {e!r}", file=sys.stderr)
            return None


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
    known_hqc: list[str] | None = None  # None: never listed yet
    unchecked: list[str] = field(default_factory=list)  # the sources that did not answer
    kept: list[str] = field(default_factory=list)  # prefixes of the alerts they would have confirmed

    def alert(self, key: str, text: str) -> None:
        if all(a.key != key for a in self.alerts):
            self.alerts.append(Alert(key, text))

    def not_checked(self, text: str, *alerts: str) -> None:
        """Records a source that did not answer, and the alerts that depend on it, by prefix."""
        if text not in self.unchecked:
            self.unchecked.append(text)
        self.kept += alerts

    def keep(self, previous: set[str]) -> None:
        """Keeps the previous alerts that could not be checked: silence does not settle them."""
        for key in sorted(previous):
            if any(f"{key}:".startswith(prefix) for prefix in self.kept):
                self.alert(key, f"`{key}`: kept from the previous report, not checked this time.")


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
        report.not_checked("`cargo audit` is not installed: advisories were not checked.", "audit:")
    else:
        proc = run(["cargo", "audit", "--json"])
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            data = None
        if data is None:
            lines.append(f"- `cargo audit` failed: `{proc.stderr.strip()[-300:]}`")
            report.not_checked("`cargo audit` failed to run.", "audit:")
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
        report.not_checked("`cargo deny` is not installed: advisories were not checked.", "deny:")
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
            report.not_checked("`cargo deny check advisories` failed.", "deny:")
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
            if c.outage:
                kinds = ("lookup", "stable", "update")
                report.not_checked(f"`{name}`: {c.error}", *(f"{kind}:{name}:" for kind in kinds))
            else:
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
            first_failed = found is None and previous_hqc is None
            if found is None:
                report.not_checked(f"{prim['name']}: the crates.io search failed.", f"new:{prim['name']}:")
                found = previous_hqc or []
            known = set(previous_hqc or []) | set(prim.get("candidates", [])) | set(current)
            for name in found:
                if name not in names:
                    names.append(name)
                if previous_hqc is not None and name not in known:
                    report.alert(f"new:{prim['name']}:{name}", f"New {prim['name']} crate on crates.io: `{name}`.")
            # A crate once seen stays known: it is not new when a later search lists it again. A first
            # run whose search failed records nothing, or the next one would find every crate new.
            if not first_failed:
                report.known_hqc = sorted(known | set(found))
        lines += [
            "",
            f"### {prim['name']}",
            "",
            "| Crate | Role | Recent downloads | Newest | Last release | Repository |",
            "|---|---|---:|---|---|---|",
        ]
        crates = {n: cio.crate(n) for n in names}
        best_current = max((crates[c].recent_downloads for c in current if crates[c].found), default=None)
        if any(crates[c].outage for c in current):
            best_current = None  # nothing to compare with: the missing crate may be the most downloaded
            report.kept.append(f"overtake:{prim['name']}:")
        for name in names:
            c = crates[name]
            role = "current" if name in current else ("library" if name in general else "alternative")
            if not c.found:
                lines.append(f"| `{name}` | {role} | | | | {c.error} |")
                if c.outage:
                    report.not_checked(f"`{name}`: {c.error}", f"stale:{name}:", f"overtake:{prim['name']}:{name}:")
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


def report_state(report: Report) -> dict:
    return {"alerts": sorted(a.key for a in report.alerts), "hqc": report.known_hqc}


def state_of(text: str) -> dict | None:
    m = STATE_RE.search(text)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return None


def outdated(text: str, report: Report) -> bool:
    """Whether a report still says that sources did not answer, now that they all have."""
    return not report.unchecked and UNCHECKED in text


def render(report: Report, new_keys: set[str], repo: str) -> str:
    today = dt.date.today().isoformat()
    head = [
        f"# {REPORT_TITLE}",
        "",
        f"Updated {today} by `scripts/watch/upstream_watch.py` "
        f"([workflow](https://github.com/{repo}/blob/main/.github/workflows/upstream-watch.yml)). "
        "The watch runs every day and rewrites this file through an auto-merged pull request "
        "whenever the alerts change; alerts marked **new** were not in the previous report.",
        "",
        "## Alerts",
        "",
    ]
    if report.alerts:
        head += [f"- {'**new** ' if a.key in new_keys else ''}{a.text}" for a in report.alerts]
    else:
        head.append("None.")
    if report.unchecked:
        head += ["", f"{UNCHECKED}, so the alerts that depend on it are those of the previous report:", ""]
        head += [f"- {text}" for text in report.unchecked]
    state = json.dumps(report_state(report), sort_keys=True)
    return "\n".join(head) + "\n\n" + "\n\n".join(report.sections) + f"\n\n<!-- upstream-watch-state: {state} -->\n"


def pr_body(new_alerts: list[Alert], gone: list[str], count: int, unchecked: list[str]) -> str:
    lines = [
        f"The daily upstream watch rewrites `{REPORT_PATH}` "
        f"({count} alerts in all). Auto-merge is on: this pull request merges once CI passes.",
        "",
    ]
    if new_alerts:
        lines += ["New alerts:", ""] + [f"- {a.text}" for a in new_alerts] + [""]
    if gone:
        lines += ["Alerts gone since the last report:", ""] + [f"- `{k}`" for k in gone] + [""]
    if not (new_alerts or gone or unchecked):
        lines += ["The alerts are the same: the rest of the report is brought up to date.", ""]
    if unchecked:
        lines += [f"{UNCHECKED}:", ""] + [f"- {text}" for text in unchecked] + [""]
    return "\n".join(lines)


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

    def ensure_label(self) -> None:
        try:
            self.call("POST", "/labels", {"name": LABEL, "color": "0e8a16", "description": "Daily upstream watch"})
        except urllib.error.HTTPError as e:
            if e.code != 422:  # 422: it exists already
                raise

    def open_pr(self) -> dict | None:
        owner = self.repo.split("/")[0]
        pulls = self.call("GET", f"/pulls?state=open&head={owner}:{urllib.parse.quote(BRANCH)}&per_page=1") or []
        return pulls[0] if pulls else None

    def file_on_branch(self, path: str) -> tuple[str | None, str]:
        """The blob sha and text of a file on BRANCH; (None, "") when it is absent."""
        try:
            data = self.call("GET", f"/contents/{path}?ref={urllib.parse.quote(BRANCH)}")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, ""
            raise
        return data["sha"], base64.b64decode(data.get("content") or "").decode()

    def reset_branch(self) -> None:
        """Points BRANCH at main's head, creating the branch if needed."""
        main_sha = self.call("GET", "/git/ref/heads/main")["object"]["sha"]
        try:
            self.call("PATCH", f"/git/refs/heads/{BRANCH}", {"sha": main_sha, "force": True})
        except urllib.error.HTTPError as e:
            if e.code not in (404, 422):  # 404 or 422: no such branch yet
                raise
            self.call("POST", "/git/refs", {"ref": f"refs/heads/{BRANCH}", "sha": main_sha})

    def commit_file(self, path: str, text: str, message: str) -> None:
        sha, _ = self.file_on_branch(path)
        body = {"message": message, "content": base64.b64encode(text.encode()).decode(), "branch": BRANCH}
        if sha:
            body["sha"] = sha
        self.call("PUT", f"/contents/{path}", body)

    def close_pr(self, number: int, reason: str) -> None:
        self.call("POST", f"/issues/{number}/comments", {"body": reason})
        self.call("PATCH", f"/pulls/{number}", {"state": "closed"})
        try:
            self.call("DELETE", f"/git/refs/heads/{BRANCH}")
        except urllib.error.HTTPError:
            pass  # gone already


def set_output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{name}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="print the report, touch no file or pull request")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "maxgfr/pqbox"))
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    gh = None if args.dry_run else GitHub(args.repo, token or "")
    if gh and not token:
        parser.error("GITHUB_TOKEN is required unless --dry-run")

    # The report committed on main (the workflow's checkout) is the reference.
    report_file = ROOT / REPORT_PATH
    on_main = report_file.read_text(encoding="utf-8") if report_file.exists() else ""
    state = state_of(on_main)
    previous_alerts = set(state.get("alerts", [])) if state else set()
    # The first run records the HQC crates that exist; later runs flag the ones that appear.
    previous_hqc = state.get("hqc") if state else None

    # An open pull request holds the alerts found since: an outage does not settle them either.
    pr = gh.open_pr() if gh else None
    proposed = gh.file_on_branch(REPORT_PATH)[1] if pr else ""
    proposed_state = state_of(proposed) or {}
    pending = set(proposed_state.get("alerts", []))

    report = Report()
    cio = CratesIo()
    check_advisories(report)
    check_pinned(report, cio)
    check_candidates(report, cio, previous_hqc)
    report.keep(previous_alerts | pending)
    for text in report.unchecked:
        print(f"::error::not checked: {text}", file=sys.stderr)
    status = 1 if report.unchecked else 0

    new_alerts = [a for a in report.alerts if a.key not in previous_alerts]
    gone = sorted(previous_alerts - {a.key for a in report.alerts})
    body = render(report, {a.key for a in new_alerts}, args.repo)
    changed = state != report_state(report) or outdated(on_main, report)

    if gh is None:
        print(body, end="")
        print(
            f"[dry run] {len(report.alerts)} alerts, {len(new_alerts)} new and {len(gone)} gone "
            f"since {REPORT_PATH}; a pull request would be {'opened' if changed else 'skipped'}",
            file=sys.stderr,
        )
        return status

    set_output("pr", "")
    if not changed:
        print(f"the alerts match {REPORT_PATH} on main: no pull request")
        # An open one may hold an alert that could not be checked again.
        if pr and not report.unchecked:
            gh.close_pr(pr["number"], f"The alerts match `{REPORT_PATH}` on main again: nothing to update.")
            print(f"closed #{pr['number']}")
        return status

    # An open pull request that already proposes these alerts is left alone, so that CI does not
    # run again every day for download counts alone. During an outage the alerts alone are compared:
    # the known HQC crates are then those of main.
    now = report_state(report)
    same = pending == set(now["alerts"]) if report.unchecked else proposed_state == now and not outdated(proposed, report)
    if pr and same:
        print(f"#{pr['number']} already proposes these alerts")
        set_output("pr", str(pr["number"]))
        return status

    gh.reset_branch()
    gh.commit_file(REPORT_PATH, body, PR_TITLE)
    text = pr_body(new_alerts, gone, len(report.alerts), report.unchecked)
    if pr:
        gh.call("PATCH", f"/pulls/{pr['number']}", {"body": text})
        print(f"updated #{pr['number']}")
    else:
        pr = gh.call("POST", "/pulls", {"title": PR_TITLE, "head": BRANCH, "base": "main", "body": text})
        gh.ensure_label()
        gh.call("POST", f"/issues/{pr['number']}/labels", {"labels": [LABEL]})
        print(f"opened #{pr['number']}")
    set_output("pr", str(pr["number"]))
    return status


if __name__ == "__main__":
    sys.exit(main())
