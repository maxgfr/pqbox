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
   file name: what a Homebrew formula downloads and checks). Before publishing, the release job
   attests the build provenance of every asset, `SHA256SUMS` included
   (`actions/attest-build-provenance`; see [Verify a release](#verify-a-release));
4. published to crates.io (`pqbox`, then `pqbox-cli`), PyPI and npm by a second Release run, which
   the release job starts once it has checked that the tag and the GitHub release exist and match
   what was built (see [Publish an existing release](#publish-an-existing-release)). Publishing
   runs apart because crates.io trusted publishing refuses the `workflow_run` trigger the release
   runs from.

A run releases only the commit CI passed on, and only while `main` is still at it. If `main` moves
during the run, it fails before tagging and publishes nothing; re-running it would not help, as the
CI run of the new `main` head starts the next release. A merge made with `GITHUB_TOKEN` (Dependabot,
the upstream watch report) starts no CI run by itself, so the failed run starts one if there is none.

No registry token is stored in the repository. Each registry trusts this workflow through
**trusted publishing**: the publish job presents its GitHub OIDC identity (repository, workflow
file and environment) and receives a short-lived token. Publishing needs no approval: each
publish job starts as soon as the publish run has checked the tag and the GitHub release, in an
**environment** (`crates-io`, `pypi`, `npm`) that only allows `main`. The environments restrict
publishing to `main` and scope the OIDC identity each registry trusts.

The semantic-release toolchain is pinned in [`scripts/release/package.json`](scripts/release/package.json)
and its lockfile, and installed with `npm ci --ignore-scripts`. To update it, change the versions
in `package.json`, run `npm install --package-lock-only --ignore-scripts` in `scripts/release`,
and commit both files.

The toolchain holds no pre-release. semantic-release 26 depends on beta versions of
`@semantic-release/commit-analyzer` (14), `@semantic-release/release-notes-generator` (15) and
`@semantic-release/npm` (14), so `package.json` overrides them with their latest stable versions
(13.0.1, 14.1.1, 13.2.0); a dry run analyzes commits and writes release notes exactly as
semantic-release 25 did. `conventional-changelog-conventionalcommits` stays on 9, since 10 needs the
writer of release-notes-generator 15 ([`dependabot.yml`](.github/dependabot.yml) ignores its
majors). Drop each override once the plugin's new major is stable, and the `ignore` with
release-notes-generator's. semantic-release 26 needs Node 26.13 or later, which the release jobs
set up.

## Verify a release

Every asset of a GitHub release made after v1.1.0 (the CLI binaries, the wheels, the sdist, the
npm tarball and `SHA256SUMS`) has a signed [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance)
attestation, stored by GitHub. It binds the file's SHA-256 to the workflow run that built it, the
repository, the workflow file and the commit. Check a downloaded file with the GitHub CLI:

```sh
gh release download v1.1.1 -R maxgfr/pqbox -p 'pqbox-aarch64-apple-darwin' -p SHA256SUMS
gh attestation verify pqbox-aarch64-apple-darwin -R maxgfr/pqbox
gh attestation verify SHA256SUMS -R maxgfr/pqbox
sha256sum --check --ignore-missing SHA256SUMS
```

`gh attestation verify` fails unless the file is byte for byte what a `maxgfr/pqbox` workflow
attested. The npm package also carries npm's own provenance statement (`npm audit signatures`).

## One-time setup

Do this once per repository. The values below assume the repository `maxgfr/pqbox` and the
workflow file `release.yml`; adjust them if either changes, because each registry checks them
exactly.

Trusted publishing cannot create a package on crates.io or npm: it only publishes new versions of
a crate or package that already exists. So the first version of `pqbox` and `pqbox-cli` on
crates.io, and of `pqbox` on npm, is published once from a maintainer's machine, from the tag and
the GitHub release the first automated release made (`v1.0.0` below). Nothing is stored in GitHub
for it. PyPI can trust a project before it exists (a pending publisher), so CI makes its first
publish. Until steps 2 and 4 are done, the crates.io and npm jobs of a publish run fail, since there
is nothing to trust yet; the GitHub release and PyPI are not affected, and step 5 publishes the
rest.

### 1. GitHub environments

In **Settings → Environments**, create `crates-io`, `pypi` and `npm`. For each one:

- **Deployment branches and tags**: "Selected branches and tags", with the branch `main` (the
  publish jobs run from a `workflow_dispatch` on `main`).
- No required reviewers (publishing is automatic) and no secrets (trusted publishing does not
  use any).

### 2. crates.io

Publish the first version of both crates from a checkout of the tag:

1. On crates.io, **Account Settings → API Tokens → New Token**, with the scope `publish-new`,
   the crate pattern `pqbox*` and the shortest expiry.
2. Run:

   ```sh
   git checkout v1.0.0
   cargo login                       # paste the token
   cargo publish --locked -p pqbox
   cargo publish --locked -p pqbox-cli
   cargo logout
   ```

3. Revoke the token.

Then, for **each** of `pqbox` and `pqbox-cli`, go to **Settings → Trusted Publishing → Add**:

| Field | Value |
|---|---|
| Publisher | GitHub |
| Repository owner | `maxgfr` |
| Repository name | `pqbox` |
| Workflow filename | `release.yml` |
| Environment | `crates-io` |

and enable "Require trusted publishing". The workflow gets its token from
`rust-lang/crates-io-auth-action`.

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

The first `pypi` publish job creates the project.

### 4. npm

Publish the first version from the exact tarball attached to the GitHub release, logged in
interactively (`npm login`, with two-factor authentication):

```sh
gh release download v1.0.0 -R maxgfr/pqbox -p 'pqbox-1.0.0.tgz'
npm publish pqbox-1.0.0.tgz --access public
```

This version has no provenance statement (it was not built and published by the workflow); the
next ones have. Then, on npmjs.com, open the package's **Settings → Trusted Publisher → GitHub
Actions**:

| Field | Value |
|---|---|
| Organization or user | `maxgfr` |
| Repository | `pqbox` |
| Workflow filename | `release.yml` |
| Environment name | `npm` |

Then, under **Publishing access**, select "Require two-factor authentication and disallow
tokens". Trusted publishing needs npm CLI 11.5.1 or later in the workflow (Node 24 ships it; the
job checks), and the workflow passes `--provenance`.

### 5. Finish the first release

Run the publish jobs for the latest release (see
[Publish an existing release](#publish-an-existing-release)):

```sh
gh workflow run release.yml -R maxgfr/pqbox -f publish_tag=v1.4.1
```

Each job publishes that version to its registry, or skips it if it is already there.

### 6. Clean up

Delete the `CARGO_REGISTRY_TOKEN` and `NPM_TOKEN` repository secrets if they exist: nothing
reads them.

## Manual release

**Actions → Release → Run workflow** on `main`, with both inputs empty, runs the same pipeline (it
still needs commits that call for a release). It takes the head of `main` without checking that CI
passed on it: look first.

## Publish an existing release

To publish, or publish again, a version that is already tagged and released on GitHub (after a
registry outage, or to finish the one-time setup), run Release on `main` with `publish_tag`:

```sh
gh workflow run release.yml -R maxgfr/pqbox -f publish_tag=v1.4.1
```

This works from v1.1.1 on. The files of v1.0.0 and v1.1.0 have no build provenance attestation, so
the run refuses them.

This is also the run every release starts once it is tagged. It builds and tags nothing. It
checks that the tag is on `main` and has a published GitHub release, then runs the three publish
jobs: crates.io from a checkout of the tag, PyPI (`pypa/gh-action-pypi-publish`) and npm from the
release's wheels, sdist and npm tarball, checked against its `SHA256SUMS` and their attestations
(built by `release.yml` on `main`). A release that lacks one of the five wheels, or any package
`SHA256SUMS` lists, is refused as a whole. Each job skips a
version the registry already has, so publishing a tag again is safe.

## Dependency updates

[Dependabot](.github/dependabot.yml) checks Cargo, npm (`packages/pqbox-js`, `scripts/release`),
pip (`crates/pqbox-py`) and GitHub Actions every day, three days after a release at the earliest,
with the RustCrypto crates in one group. Runtime Rust updates are `fix(deps)` commits, so merging
one releases a new pqbox, whose crates pin their dependencies exactly; the others are `chore` or
`ci` commits that release nothing.

[`dependabot-automerge.yml`](.github/workflows/dependabot-automerge.yml) enables auto-merge
(squash) on the Dependabot pull requests whose updates are all compatible. The others get the
`needs-review` label and wait for a human, because passing tests do not prove that a cryptographic
change is right: minor bumps of 0.x crates (breaking under Cargo's rules, which covers most
RustCrypto crates), 0.0.x bumps (libcrux), majors, pre-releases, and any update whose metadata does
not say what kind it is. CI is the gate for the rest: the ruleset "main: CI must pass" holds the merge until
every required job passes (tests with and without the suite features, interop, fuzzing,
cargo-audit, cargo-deny, and no benchmark more than 10% slower in instructions than on `main`),
so a bump that breaks the API, a test or performance stays open with a red CI (the workflow
refuses to enable auto-merge if `main` requires no check, since `gh pr merge --auto` would then
merge at once).
The three-day delay is mandatory, security updates included: on top of Dependabot's cooldown, the
workflow enables auto-merge only once every new version was published at least 72 hours earlier
on its registry (crates.io, npm, PyPI, or the GitHub release of an action); a younger or undated
one gets the `waiting-cooldown` label and is re-checked every day. Repository admins bypass the
ruleset, so they can still push to `main`.
`GITHUB_TOKEN` cannot bypass a ruleset in a personal repository, so `scripts/release-commit.sh`
makes the version-bump commit on a staging branch, gives it the statuses `main` requires (it only
changes version numbers of a commit that passed CI), and fast-forwards `main` to it.

A merge made with `GITHUB_TOKEN` starts no workflow, so by default
[`dependabot-post-merge.yml`](.github/workflows/dependabot-post-merge.yml) waits for the merge and
starts CI on `main` itself, and the last job of that run starts Release. To have the merge push trigger
CI directly instead, store a GitHub App or fine-grained token (contents and pull requests: write)
as the Dependabot secret `DEPENDABOT_AUTOMERGE_TOKEN`.
