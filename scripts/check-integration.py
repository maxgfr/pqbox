#!/usr/bin/env python3
"""Read-only consumer check for PQBox's app integration policy.

Run against a Git checkout. This is a dependency/lockfile gate, not a proof of
cryptographic correctness. It prints filenames and versions only, never file
contents or credential values.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

MINIMUM = {"pqbox": (1, 2, 1), "llm-connect": (3, 0, 5)}
# Crate versions withdrawn for a security defect, refused in every Cargo.lock.
REFUSED_CRATES = {
    # RUSTSEC-2026-0662: wrong conversion of long prehashes on P-521. PQBox uses P-384, which is not
    # affected, but the consumer may use P-521 through the same crate.
    ("ecdsa", "0.17.0-rc.23"): "RUSTSEC-2026-0662, P-521 only; update to 0.17.1 or later",
    ("ecdsa", "0.17.0"): "RUSTSEC-2026-0662, P-521 only; update to 0.17.1 or later",
}
VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
# "npm:<package>@<version>": what an alias, such as "legacy": "npm:pqbox@1.0.0", resolves to.
NPM_ALIAS = re.compile(r"^npm:(@[^/@]+/[^@]+|[^@]+)(?:@(.*))?$")
NPM_LOCKS = {"package-lock.json", "npm-shrinkwrap.json"}


def version(value: str) -> tuple[int, int, int] | None:
    match = VERSION.fullmatch(value)
    if match:
        return tuple(map(int, match.groups()))
    if re.match(r"^\d+\.\d+\.\d+-", value):
        return (0, 0, 0)  # an experimental/pre-release version is never approved
    return None


def files(root: Path) -> list[Path]:
    tracked = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
    # A file name can hold any byte: one that is not UTF-8 is not a lockfile, and must not stop the check.
    return [root / os.fsdecode(p) for p in tracked.split(b"\0") if p]


def add_version(results: dict[str, set[tuple[int, int, int]]], name: str, value: object) -> None:
    if name not in results:
        return
    found = version(value) if isinstance(value, str) else None
    if found is None:
        raise ValueError(f"unrecognized locked version for {name}")
    results[name].add(found)


def add_npm_version(results: dict[str, set[tuple[int, int, int]]], name: str, value: object) -> None:
    alias = NPM_ALIAS.match(value) if isinstance(value, str) else None
    if alias:  # the package installed under the alias, not the alias
        name, value = alias[1], alias[2]
    add_version(results, name, value)


def npm_versions(data: dict, results: dict[str, set[tuple[int, int, int]]]) -> None:
    if "packages" in data:  # npm lockfile v2/v3
        for key, entry in data["packages"].items():
            if not key or entry.get("link"):
                continue
            name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
            add_npm_version(results, name, entry.get("version"))
    elif "dependencies" in data:  # npm lockfile v1 has nested resolved records
        def visit(dependencies: dict) -> None:
            for name, entry in dependencies.items():
                add_npm_version(results, name, entry.get("version"))
                visit(entry.get("dependencies", {}))
        visit(data["dependencies"])
    elif data.get("lockfileVersion") not in {1, 2, 3}:
        raise ValueError("unrecognized npm lockfile")


def bun_versions(data: str, results: dict[str, set[tuple[int, int, int]]], producer: bool = False) -> None:
    # Bun's text lockfile is JSON with optional comments and trailing commas.
    # Preserve quoted strings while stripping only syntax outside them.
    strings = r'"(?:[^"\\]|\\.)*"'
    data = re.sub(strings + r"|//[^\r\n]*|/\*.*?\*/",
                  lambda m: m[0] if m[0].startswith('"') else "", data, flags=re.S)
    data = re.sub(strings + r"|,\s*(?=[}\]])",
                  lambda m: m[0] if m[0].startswith('"') else "", data)
    lock = json.loads(data)
    packages = lock["packages"]
    for entry in packages.values():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            raise ValueError("unrecognized Bun package record")
        name, separator, resolved = entry[0].rpartition("@")
        if separator and name in results:
            # The llm-connect source monorepo references its *own* workspace.
            # It has no published resolution for itself; all external copies
            # and PQBox still have to satisfy the normal version policy.
            if (producer and name == "llm-connect"
                    and resolved == "workspace:packages/llm-connect"
                    and lock.get("workspaces", {}).get("packages/llm-connect", {}).get("name") == name):
                continue
            add_version(results, name, resolved)


def pnpm_versions(data: str, results: dict[str, set[tuple[int, int, int]]]) -> None:
    # Read package resolutions, not the importer dependency specifiers.
    in_packages = False
    for line in data.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = line.strip() == "packages:"
            continue
        if not in_packages or not line.startswith("  ") or line.startswith("   "):
            continue
        key = line.strip()
        match = re.match(r"^(['\"]?)(/?(?:pqbox|llm-connect)[@/][^'\"]+?)\1:(?:\s*\{.*\})?\s*$", key)
        if match:
            identifier = match[2].lstrip("/")
            name, resolved = re.split(r"[@/]", identifier, maxsplit=1)
            # Peer-dependency suffixes do not change the package version.
            resolved = re.split(r"[(\_]", resolved, maxsplit=1)[0]
            add_version(results, name, resolved)
        elif re.match(r"^['\"]?/?(?:pqbox|llm-connect)[@/]", key):
            raise ValueError("unrecognized pnpm package record")


def yarn_versions(data: str, results: dict[str, set[tuple[int, int, int]]]) -> None:
    # Yarn descriptors are version *requests*. Use each entry's resolved version
    # field, including range selectors and grouped descriptors (Classic/Berry).
    descriptors: set[str] = set()
    resolved: str | None = None

    def flush() -> None:
        for name in descriptors:
            add_version(results, name, resolved)

    for line in data.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            flush()
            descriptors = set()
            resolved = None
            header = line.strip().removesuffix(":").strip('"\'')
            for descriptor in header.split(","):
                descriptor = descriptor.strip().strip('"\'')
                for name in results:
                    # `alias@npm:package@range` installs the package, whatever the alias is called.
                    alias = re.match(r"^.+?@npm:(@?[^@]+)@", descriptor + "@")
                    if alias and not re.match(r"^[\d^~<>=*]", alias[1]):
                        if alias[1] == name:
                            descriptors.add(name)
                    elif descriptor.startswith(name + "@"):
                        descriptors.add(name)
            continue
        if line.startswith("  ") and not line.startswith("   "):
            match = re.match(r'^  version(?::\s*|\s+)(.*)$', line)
            if match:
                resolved = match[1].strip().strip('"\'')
    flush()


def lock_versions(path: Path, producer: bool = False) -> dict[str, set[tuple[int, int, int]]]:
    results = {name: set() for name in MINIMUM}
    if path.name in NPM_LOCKS:
        npm_versions(json.loads(path.read_text()), results)
    elif path.name in {"Cargo.lock", "uv.lock", "poetry.lock"}:
        for package in tomllib.loads(path.read_text()).get("package", []):
            add_version(results, package.get("name"), package.get("version"))
    elif path.name == "bun.lock":
        bun_versions(path.read_text(), results, producer)
    elif path.name == "pnpm-lock.yaml":
        pnpm_versions(path.read_text(), results)
    elif path.name == "yarn.lock":
        yarn_versions(path.read_text(), results)
    return results


def refused_crates(path: Path) -> list[str]:
    """The refused crates of a Cargo.lock. Same-named packages of other ecosystems are unrelated."""
    if path.name != "Cargo.lock":
        return []
    found = set()
    for package in tomllib.loads(path.read_text()).get("package", []):
        key = (package.get("name"), package.get("version"))
        if key in REFUSED_CRATES:
            found.add(f"{key[0]} {key[1]} is refused ({REFUSED_CRATES[key]})")
    return sorted(found)


def run(root: Path, requirements: set[str], producer: bool = False) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    resolved: dict[str, set[tuple[int, int, int]]] = {name: set() for name in MINIMUM}
    tracked = files(root)
    if producer:
        manifest = root / "packages/llm-connect/package.json"
        if (manifest not in tracked or manifest.is_symlink()
                or not manifest.is_file() or not manifest.resolve().is_relative_to(root)
                or json.loads(manifest.read_text()).get("name") != "llm-connect"):
            return ["llm-connect producer must contain the tracked source package"]
    for path in tracked:
        if path.name not in NPM_LOCKS | {
            "pnpm-lock.yaml", "yarn.lock", "bun.lock",
            "Cargo.lock", "uv.lock", "poetry.lock",
        }:
            continue
        try:
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
                raise ValueError("lockfile is not a regular file inside the checkout")
            found = lock_versions(path, producer and path == root / "bun.lock")
            refused = refused_crates(path)
        except (ValueError, OSError, TypeError, KeyError, AttributeError) as error:
            errors.append(f"{path.relative_to(root)}: cannot read lockfile ({type(error).__name__})")
            continue
        errors.extend(f"{path.relative_to(root)}: {reason}" for reason in refused)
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
    parser.add_argument("--llm-connect-producer", action="store_true",
                        help="Validate the llm-connect source monorepo, not a consuming app.")
    args = parser.parse_args()
    if args.llm_connect_producer and args.require_llm_connect:
        parser.error("producer mode cannot satisfy an external llm-connect requirement")
    required = set()
    if args.require_pqbox or args.require_llm_connect or args.llm_connect_producer:
        required.add("pqbox")
    if args.require_llm_connect:
        required.add("llm-connect")
    failures = run(args.repo.resolve(), required, args.llm_connect_producer)
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
