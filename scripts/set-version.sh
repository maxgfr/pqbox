#!/usr/bin/env bash
# Sets one version everywhere pqbox is published from, so crates.io, PyPI and npm always ship the
# same number:
#   - Cargo.toml [workspace.package] (pqbox, pqbox-cli, pqbox-py, pqbox-wasm inherit it; the Python
#     wheel reads it through maturin, as pyproject.toml declares the version dynamic);
#   - the exact `pqbox = "=X"` requirement of pqbox-cli, so the CLI always pins the matching library;
#   - the workspace entries of Cargo.lock and the pqbox entry of the fuzz lockfile, so locked
#     builds continue to accept both lockfiles;
#   - packages/pqbox-js/package.json and package-lock.json.
# Usage: scripts/set-version.sh <semver>
set -euo pipefail

version="${1:?usage: scripts/set-version.sh <version>}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] ||
  { echo "not a semver version: $version" >&2; exit 1; }

cd "$(dirname "$0")/.."

# Rewrites the first `version = ...` line that follows the line `after`, and fails if there is none.
set_version() {
  local file=$1 after=$2
  awk -v v="$version" -v after="$after" '
    armed && !done && /^version = / { $0 = "version = \"" v "\""; done = 1 }
    $0 == after { armed = 1 }
    { print }
    END { exit !done }' "$file" > "$file.tmp" ||
    { rm -f "$file.tmp"; echo "no version line after '$after' in $file" >&2; exit 1; }
  mv "$file.tmp" "$file"
}

set_version Cargo.toml '[workspace.package]'
for crate in pqbox pqbox-cli pqbox-py pqbox-wasm; do
  set_version Cargo.lock "name = \"$crate\""
done
set_version crates/pqbox-core/fuzz/Cargo.lock 'name = "pqbox"'

perl -pi -e 's/^(pqbox = \{ path = "\.\.\/pqbox-core", version = )"=[^"]*"/$1"='"$version"'"/' crates/pqbox-cli/Cargo.toml
grep -q "version = \"=$version\"" crates/pqbox-cli/Cargo.toml ||
  { echo "no pqbox requirement to update in crates/pqbox-cli/Cargo.toml" >&2; exit 1; }

# package.json: the first "version" is the package's own. package-lock.json: the root object and
# its packages[""] entry (the first two).
perl -0pi -e 's/"version": "[^"]*"/"version": "'"$version"'"/' packages/pqbox-js/package.json
perl -0pi -e '$n = 0; s/"version": "[^"]*"/$n++ < 2 ? "\"version\": \"'"$version"'\"" : $&/ge' packages/pqbox-js/package-lock.json
for f in packages/pqbox-js/package.json packages/pqbox-js/package-lock.json; do
  grep -q "\"version\": \"$version\"" "$f" || { echo "no version to update in $f" >&2; exit 1; }
done

echo "pqbox version set to $version"
