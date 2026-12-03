#!/usr/bin/env bash
# Commits the files scripts/set-version.sh changed to main through the GraphQL
# createCommitOnBranch mutation, so GitHub signs the commit (it shows as Verified), then moves the
# local checkout onto it. semantic-release tags whatever HEAD is after its prepare step, so the
# tag lands on this commit. Fails, without committing, if main is no longer at the local HEAD.
# Usage: scripts/release-commit.sh <version>   (needs GITHUB_TOKEN or GH_TOKEN, and GITHUB_REPOSITORY)
set -euo pipefail

version="${1:?usage: scripts/release-commit.sh <version>}"
: "${GITHUB_TOKEN:-${GH_TOKEN:?}}" "${GITHUB_REPOSITORY:?}"

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

files=(Cargo.toml Cargo.lock crates/pqbox-cli/Cargo.toml packages/pqbox-js/package.json packages/pqbox-js/package-lock.json)
for f in "${files[@]}"; do
  jq -n --arg path "$f" --rawfile contents <(base64 < "$f" | tr -d '\n') '{path: $path, contents: $contents}'
done | jq -s . > "$tmp/additions.json"

jq -n \
  --arg repo "$GITHUB_REPOSITORY" \
  --arg head "$(git rev-parse HEAD)" \
  --arg headline "chore(release): v$version" \
  --slurpfile additions "$tmp/additions.json" \
  '{
    query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid url } } }",
    variables: { input: {
      branch: { repositoryNameWithOwner: $repo, branchName: "main" },
      expectedHeadOid: $head,
      message: { headline: $headline },
      fileChanges: { additions: $additions[0] }
    } }
  }' > "$tmp/body.json"

gh api graphql --input "$tmp/body.json" > "$tmp/response.json"
oid=$(jq -r '.data.createCommitOnBranch.commit.oid // empty' "$tmp/response.json")
[[ -n "$oid" ]] || { echo "createCommitOnBranch failed:" >&2; cat "$tmp/response.json" >&2; exit 1; }
echo "committed $(jq -r '.data.createCommitOnBranch.commit.url' "$tmp/response.json")"

git fetch --quiet origin main
git reset --hard "$oid"
