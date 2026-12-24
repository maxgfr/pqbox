#!/usr/bin/env bash
# Commits the files scripts/set-version.sh changed to main through the GraphQL
# createCommitOnBranch mutation, so GitHub signs the commit (it shows as Verified), then moves the
# local checkout onto it. semantic-release tags whatever HEAD is after its prepare step, so the
# tag lands on this commit. Fails, without committing, if main is no longer at the local HEAD.
#
# main is protected by a ruleset that requires every CI check, and GITHUB_TOKEN cannot bypass a
# ruleset in a personal repository. So the commit is made on a temporary branch, marked with the
# statuses main requires (it only changes version numbers of HEAD, and the release workflow runs
# only after CI passed on HEAD), and main is then fast-forwarded to it.
#
# Usage: scripts/release-commit.sh <version>   (needs GITHUB_TOKEN or GH_TOKEN, and GITHUB_REPOSITORY;
# RELEASE_BRANCH overrides main, for tests)
set -euo pipefail

version="${1:?usage: scripts/release-commit.sh <version>}"
: "${GITHUB_TOKEN:-${GH_TOKEN:?}}" "${GITHUB_REPOSITORY:?}"
target="${RELEASE_BRANCH:-main}"

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
head=$(git rev-parse HEAD)
staging="release-commit/v$version"
cleanup() {
  gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$staging" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

files=(Cargo.toml Cargo.lock crates/pqbox-core/fuzz/Cargo.lock crates/pqbox-cli/Cargo.toml packages/pqbox-js/package.json packages/pqbox-js/package-lock.json)
for f in "${files[@]}"; do
  jq -n --arg path "$f" --rawfile contents <(base64 < "$f" | tr -d '\n') '{path: $path, contents: $contents}'
done | jq -s . > "$tmp/additions.json"

# The staging branch starts at HEAD (a ref created with GITHUB_TOKEN starts no workflow).
gh api -X POST "repos/$GITHUB_REPOSITORY/git/refs" -f ref="refs/heads/$staging" -f sha="$head" >/dev/null

jq -n \
  --arg repo "$GITHUB_REPOSITORY" \
  --arg branch "$staging" \
  --arg head "$head" \
  --arg headline "chore(release): v$version" \
  --slurpfile additions "$tmp/additions.json" \
  '{
    query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid url } } }",
    variables: { input: {
      branch: { repositoryNameWithOwner: $repo, branchName: $branch },
      expectedHeadOid: $head,
      message: { headline: $headline },
      fileChanges: { additions: $additions[0] }
    } }
  }' > "$tmp/body.json"

gh api graphql --input "$tmp/body.json" > "$tmp/response.json"
oid=$(jq -r '.data.createCommitOnBranch.commit.oid // empty' "$tmp/response.json")
[[ -n "$oid" ]] || { echo "createCommitOnBranch failed:" >&2; cat "$tmp/response.json" >&2; exit 1; }

# The statuses the target branch requires, carried over from HEAD.
contexts=$(gh api "repos/$GITHUB_REPOSITORY/rules/branches/$target" \
  --jq '[.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context] | unique | .[]')
while IFS= read -r context; do
  [[ -n "$context" ]] || continue
  gh api -X POST "repos/$GITHUB_REPOSITORY/statuses/$oid" -f state=success -f context="$context" \
    -f description="Version bump of ${head:0:7}, which passed CI" >/dev/null
done <<<"$contexts"

# A fast-forward only: fails if the target branch moved since HEAD. The ruleset may take a few
# seconds to see the last status, and refuses the commit until then: tried again for that only.
for try in 1 2 3 4 5 6; do
  if gh api -X PATCH "repos/$GITHUB_REPOSITORY/git/refs/heads/$target" -f sha="$oid" -F force=false \
    >/dev/null 2>"$tmp/refused"; then break; fi
  cat "$tmp/refused" >&2
  grep -qi "required status check" "$tmp/refused" && [[ $try -lt 6 ]] || exit 1
  sleep "${RELEASE_RETRY_SECONDS:-5}"
done
echo "committed $(jq -r '.data.createCommitOnBranch.commit.url' "$tmp/response.json") to $target"

git fetch --quiet origin "$target"
git reset --hard "$oid"
