#!/usr/bin/env python3
"""Read-only consumer check for PQBox's app integration policy.

Run against a Git checkout. This is a dependency/lockfile gate, not a proof of
cryptographic correctness. It prints filenames and versions only, never file
contents or credential values.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

MINIMUM = {"pqbox": (1, 2, 1), "llm-connect": (3, 0, 5)}
VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def version(value: str) -> tuple[int, int, int] | None:
    match = VERSION.fullmatch(value)
    if match:
        return tuple(map(int, match.groups()))
    if re.match(r"^\d+\.\d+\.\d+-", value):
        return (0, 0, 0)  # an experimental/pre-release version is never approved
    return None


def files(root: Path) -> list[Path]:
    tracked = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
    return [root / p.decode("utf-8") for p in tracked.split(b"\0") if p]


def lock_versions(path: Path) -> dict[str, set[tuple[int, int, int]]]:
    results = {name: set() for name in MINIMUM}
    if path.name == "package-lock.json":
        packages = json.loads(path.read_text()).get("packages", {})
        for key, value in packages.items():
            name = key.rsplit("/", 1)[-1]
            if name in results and (found := version(value.get("version", ""))):
                results[name].add(found)
    elif path.name in {"Cargo.lock", "uv.lock", "poetry.lock"}:
        for package in tomllib.loads(path.read_text()).get("package", []):
            name = package.get("name")
            if name in results and (found := version(package.get("version", ""))):
                results[name].add(found)
    elif path.name in {"bun.lock", "pnpm-lock.yaml", "yarn.lock"}:
        data = path.read_text()
        for name in MINIMUM:
            for match in re.finditer(r"(?<![\w-])" + re.escape(name) + r"@(?:npm:)?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?)", data):
                if (found := version(match[1])):
                    results[name].add(found)
    return results


def run(root: Path, requirements: set[str]) -> list[str]:
    errors: list[str] = []
    resolved: dict[str, set[tuple[int, int, int]]] = {name: set() for name in MINIMUM}
    for path in files(root):
        if not path.is_file() or path.name not in {
            "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
            "Cargo.lock", "uv.lock", "poetry.lock",
        }:
            continue
        try:
            found = lock_versions(path)
        except (ValueError, OSError) as error:
            errors.append(f"{path.relative_to(root)}: cannot read lockfile ({type(error).__name__})")
            continue
        for name, versions in found.items():
            resolved[name].update(versions)
            for item in sorted(versions):
                if item < MINIMUM[name] or item[0] != MINIMUM[name][0]:
                    errors.append(f"{path.relative_to(root)}: {name} {'.'.join(map(str, item))} is outside the approved range")
    for name in requirements:
        if not resolved[name]:
            errors.append(f"No locked {name} version found")
    for name, versions in resolved.items():
        print(f"{name}: {', '.join('.'.join(map(str, v)) for v in sorted(versions)) or 'not detected'}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("--require-pqbox", action="store_true")
    parser.add_argument("--require-llm-connect", action="store_true")
    args = parser.parse_args()
    required = set()
    if args.require_pqbox or args.require_llm_connect:
        required.add("pqbox")
    if args.require_llm_connect:
        required.add("llm-connect")
    failures = run(args.repo.resolve(), required)
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
