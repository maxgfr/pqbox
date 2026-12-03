# Releasing

Releases are automatic. When CI passes on `main`, [`release.yml`](.github/workflows/release.yml)
runs semantic-release over the conventional commits since the last `v*` tag. Any `fix`, `feat`,
`perf` or breaking change produces a new version, which is:

1. set in every manifest by `scripts/set-version.sh`;
2. used to build the wheels, the sdist, the npm package and the `pqbox` CLI binaries
   (`pqbox-<target>` for `aarch64-apple-darwin`, `x86_64-apple-darwin`,
   `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`, each checked to print
   `pqbox <version>` and to pass `pqbox selftest`);
3. committed to `main` by `scripts/release-commit.sh` (signed by GitHub), tagged `v<version>`,
   and published as a GitHub release with the artifacts and `SHA256SUMS` (one line per asset, by
   file name: what a Homebrew formula downloads and checks);
4. published to crates.io (`pqbox`, then `pqbox-cli`), PyPI and npm, once the release job has
   checked that the tag and the GitHub release exist and match what was built.

A run releases only the commit CI passed on, and only while `main` is still at it. If `main` moves
during the run, it fails before tagging and publishes nothing; re-running it would not help, as the
CI run of the new `main` head starts the next release.

No registry token is stored in the repository. Each registry trusts this workflow through
**trusted publishing**: the publish job presents its GitHub OIDC identity (repository, workflow
file and environment) and receives a short-lived token. Each publish job runs in a **protected
environment** (`crates-io`, `pypi`, `npm`), so a publish needs that environment's approval. The
GitHub release and its binaries do not wait for those approvals: only the three publish jobs run
in an environment.

The semantic-release toolchain is pinned in [`scripts/release/package.json`](scripts/release/package.json)
and its lockfile, and installed with `npm ci --ignore-scripts`. To update it, change the versions
in `package.json`, run `npm install --package-lock-only --ignore-scripts` in `scripts/release`,
and commit both files.

## One-time setup

Do this once per repository, before the first automated release. The values below assume the
repository `maxgfr/pqbox` and the workflow file `release.yml`; adjust them if either changes,
because each registry checks them exactly.

### 1. GitHub environments

In **Settings → Environments**, create `crates-io`, `pypi` and `npm`. For each one:

- **Required reviewers**: add the maintainers who approve releases (and keep "Prevent
  self-review" on if more than one person can approve).
- **Deployment branches and tags**: "Selected branches and tags", with the branch `main` (the
  workflow runs from a `workflow_run` event on `main`).
- No secrets: trusted publishing does not use any.

### 2. crates.io

Trusted publishing only applies to crates that already exist, so the very first version of each
crate is published by hand (`cargo login`, then `cargo publish -p pqbox` and
`cargo publish -p pqbox-cli`). Then, for **each** of `pqbox` and `pqbox-cli`, on crates.io go to
**Settings → Trusted Publishing → Add**:

| Field | Value |
|---|---|
| Publisher | GitHub |
| Repository owner | `maxgfr` |
| Repository name | `pqbox` |
| Workflow filename | `release.yml` |
| Environment | `crates-io` |

The workflow gets its token from `rust-lang/crates-io-auth-action`. Once it works, enable
"Require trusted publishing" in each crate's settings and revoke any old API token.

### 3. PyPI

On pypi.org, **Your account → Publishing → Add a new pending publisher** (or, once the project
exists, the project's **Settings → Publishing**):

| Field | Value |
|---|---|
| PyPI project name | `pqbox` |
| Owner | `maxgfr` |
| Repository name | `pqbox` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

### 4. npm

Trusted publishing needs the package to exist on npm and npm CLI 11.5.1 or later in the
workflow (Node 24 ships it; the job checks). Publish the first version by hand if the package does
not exist yet (`npm publish --access public` from a build of `packages/pqbox-js`). Then, on
npmjs.com, open the package's **Settings → Trusted Publisher → GitHub Actions**:

| Field | Value |
|---|---|
| Organization or user | `maxgfr` |
| Repository | `pqbox` |
| Workflow filename | `release.yml` |
| Environment name | `npm` |

Then, under **Publishing access**, select "Require two-factor authentication and disallow
tokens", and revoke any automation token. Packages published this way get a provenance
statement automatically; the workflow also passes `--provenance`.

### 5. Clean up

Delete the `CARGO_REGISTRY_TOKEN` and `NPM_TOKEN` repository secrets if they exist: nothing
reads them any more.

## Manual release

**Actions → Release → Run workflow** on `main` runs the same pipeline (it still needs commits
that call for a release, and the environment approvals).

## Dependency updates

[Dependabot](.github/dependabot.yml) checks Cargo, npm (`packages/pqbox-js`, `scripts/release`),
pip (`crates/pqbox-py`) and GitHub Actions every day, three days after a release at the earliest,
with the RustCrypto crates in one group. Runtime Rust updates are `fix(deps)` commits, so merging
one releases a new pqbox, whose crates pin their dependencies exactly; the others are `chore` or
`ci` commits that release nothing.

[`dependabot-automerge.yml`](.github/workflows/dependabot-automerge.yml) enables auto-merge
(squash) for patch updates and for minor updates of crates at 1.0 or later and of npm, pip and
Actions packages. Everything else, including minor bumps of 0.x crates (breaking under Cargo's
rules, which covers most RustCrypto crates), majors and pre-releases, gets the `needs-review`
label. The ruleset "main: CI must pass" holds the merge until every CI job passes (the workflow
refuses to enable auto-merge if `main` requires no check, since `gh pr merge --auto` would then
merge at once). Repository admins bypass the ruleset, so they can still push to `main`.
`GITHUB_TOKEN` cannot bypass a ruleset in a personal repository, so `scripts/release-commit.sh`
makes the version-bump commit on a staging branch, gives it the statuses `main` requires (it only
changes version numbers of a commit that passed CI), and fast-forwards `main` to it.

A merge made with `GITHUB_TOKEN` starts no workflow, so by default
[`dependabot-post-merge.yml`](.github/workflows/dependabot-post-merge.yml) waits for the merge and
starts CI on `main` itself; Release follows that CI run as usual. To have the merge push trigger
CI directly instead, store a GitHub App or fine-grained token (contents and pull requests: write)
as the Dependabot secret `DEPENDABOT_AUTOMERGE_TOKEN`.
