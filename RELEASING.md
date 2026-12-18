# Releasing polyjose

The procedure for the owner and the release agent, from a version bump to packages on crates.io, npm, Maven Central and SPM. The workflows are the source of truth: [`release.yml`](.github/workflows/release.yml) builds, signs and attests a **draft** GitHub Release, and [`publish.yml`](.github/workflows/publish.yml) publishes exactly the draft's bytes. Both are `workflow_dispatch` only.

**Who does what (ADR 0038 §1).** Agents prepare, tag, verify, and dispatch `release.yml` (both modes) and `publish.yml` with `dry_run: true`, and only after the owner's go-ahead. Only the owner dispatches `publish.yml` with `dry_run: false`, approves an environment `publish` deployment (this approval is **Gate 3**), and presses Publish in the Maven Central Portal. An agent never approves a deployment and never publishes.

## 1. One-time setup: done

The owner did and verified all of it on 2026-11-08: the npm org `polyjose`, the Central namespace `dev.polyjose` and its user token, the bootstrap tokens, the trusted publishers, the environments, the secrets and variables, the `v*` tag ruleset, immutable releases, and the release key on the keyservers. The full steps are in the private brain repo, **polyjose-brain `releases/v0.1.0/owner-publishing-setup.md`**.

What the workflows read (names only):

| Name | Kind | Scope | Read by |
|---|---|---|---|
| `publish` | environment | owner is the required reviewer; tags `v*` and `dryrun-*` | `publish.yml`: `crates`, `npm`, `maven`, `github` jobs |
| `release-signing` | environment | tags `v*` only | `release.yml`: `sums` job, tag mode |
| `GPG_SIGNING_KEY`, `GPG_SIGNING_KEY_PASSWORD` | secret | env `release-signing` | `release.yml` `sums` |
| `GPG_FINGERPRINT` | variable | repository | `release.yml` `sums`; `publish.yml` `assets`, `github` |
| `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD` | secret | env `publish` | `publish.yml` `maven` |
| `CARGO_REGISTRY_BOOTSTRAP_TOKEN` | secret | env `publish` | `publish.yml` `crates`, only with `bootstrap: true` |
| `NPM_BOOTSTRAP_TOKEN` | secret | env `publish` | `publish.yml` `npm`, only with `bootstrap: true` |

The guide also sets a variable `GPG_SIGNING_KEY_ID`, which no workflow reads. Because the environments admit tags only, **tag-mode `release.yml` and every `publish.yml` run are dispatched from the tag ref** (`--ref vX.Y.Z`, the same value as the `tag` input). Both workflows refuse any other ref.

## 2. Release public key

[`.github/keys/polyjose-release.asc`](.github/keys/polyjose-release.asc) has fingerprint `D41352A0F5B7FA339E036C6B097272B7A3B1FFE6` (RSA 4096, expires 2029-11-04) and is also on keys.openpgp.org and keyserver.ubuntu.com ([keys README](.github/keys/README.md)). It signs `SHA256SUMS.asc` and the Maven artifacts. To verify a release:

```sh
gpg --show-keys --with-fingerprint .github/keys/polyjose-release.asc   # must show D413 52A0 ... A3B1 FFE6
gpg --import .github/keys/polyjose-release.asc   # or: gpg --keyserver hkps://keys.openpgp.org --recv-keys D41352A0F5B7FA339E036C6B097272B7A3B1FFE6
gh release download vX.Y.Z --repo bharathkontham/polyjose --dir rel && cd rel
gpg --verify SHA256SUMS.asc SHA256SUMS            # "Good signature", primary key D41352A0...
sha256sum -c SHA256SUMS                           # macOS: shasum -a 256 -c SHA256SUMS
gh attestation verify <asset> --repo bharathkontham/polyjose
```

**Rotation:** the key's expiry or any suspicion of compromise means a new key and a new ADR. Commit the new public key here, update `GPG_FINGERPRINT` and the `release-signing` secrets, and publish the key to both keyservers. On compromise, also publish the old key's revocation and an advisory ([SECURITY.md](SECURITY.md)).

## 3. Pre-release checklist

Before the tag (items 1–7) and before Gate 3 (items 8–9):

1. [ ] The candidate run (step 2 below) is green, at the release PR head, and less than about 90 days old.
2. [ ] `scripts/fuzz.sh --seconds 600` reports no crash. `jws` and `jwe` get far fewer execs per second, so also give those two a longer budget, for example `scripts/fuzz.sh --seconds 3600 jws jwe`.
3. [ ] MSRV and newest compatible versions. MSRV: `cargo +1.89.0 check -p polyjose`. Newest versions: the published crate requires each crypto crate by its tested minimum (`x.y.z`, not `=x.y.z`), so a Rust user can resolve newer versions than `Cargo.lock` holds. Work in a scratch copy of the release tree, not the checkout (for example `git worktree add --detach <dir>`), and throw it away afterwards: a dependency bump is never part of the current release. Resolver 3 holds a plain `cargo update` to versions that support the MSRV, so the check has two steps. First, the newest versions whatever Rust they need: `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=allow cargo update`, then `cargo test -p polyjose --all-features` and `cargo deny --all-features check advisories`. Second, the newest versions that support the MSRV: `git checkout Cargo.lock`, `cargo update`, then `cargo +1.89.0 check -p polyjose`. Note the crypto versions each step resolved. A failure is looked at before the release.
4. [ ] Advisories: `cargo deny --all-features check advisories` is clean, with no `rsa` ignore in `deny.toml`. Note any `rsa` 0.10.x newer than the locked one for a later update; a dependency bump is never part of the current release.
5. [ ] An orchestrator short check of `publish.yml` (secrets, pins, gating, inputs, permissions). Needed only when `publish.yml` or `scripts/release/` changed since the last release.
6. [ ] Version and changelog: `scripts/release/check-version.sh X.Y.Z --notes "$(mktemp)"` passes.
7. [ ] ML-DSA stack wipes: `scripts/check-mldsa-stack-depth.sh` passes on the release tree (every ML-DSA step of the six native libraries it builds reaches at most 75% of the stack wipe after it). If it fails, the release stops, and the wipe sizes are measured again by the rule in the `wipe` module of `crates/polyjose/src/jwk/akp.rs`.
8. [ ] The tag run is green and the draft holds every asset (step 5 below).
9. [ ] Only when the release changes platform-key code (`PlatformKey`, `AppleKey`, `AndroidKeystoreKey`, or the core's platform-key paths): the device runbooks `bindings/swift/DEVICE-TESTS.md` and `bindings/kotlin/DEVICE-TESTS.md` have been run on real devices for this release.

## 4. Release steps

1. **Version and CHANGELOG PR** (release agent, branch `chore/release-X.Y.Z`). Bump every version carrier that [`check-version.sh`](scripts/release/check-version.sh) checks: the manifests, `Cargo.lock` and `fuzz/Cargo.lock`, and the install snippets in `bindings/kotlin/README.md` and `bindings/swift/README.md`. Set the `Package.swift` url to `.../releases/download/vX.Y.Z/PolyjoseFFI.xcframework.zip`, and add a `## [X.Y.Z]` section to `CHANGELOG.md`, which becomes the release notes.
   - **Before dispatching the candidate**, on the version-bump tree, run these three locally. Each has failed a candidate run before, and a candidate attempt costs about 20 minutes:
     ```sh
     scripts/release/check-version.sh X.Y.Z             # every version carrier holds X.Y.Z
     scripts/test-all.sh node                           # the Node and facade tests, which read the version
     bindings/kotlin/scripts/check-artifacts.sh       # the AAR and jar contents and size limits
     ```
2. **Candidate** (owner's go-ahead): `gh workflow run release.yml --repo bharathkontham/polyjose --ref chore/release-X.Y.Z -f mode=candidate`. It builds everything unsigned and creates no release. When it is green:
   - `gh run download <run-id> --name apple-xcframework`
   - write the zip's SHA-256 into `Package.swift`'s `checksum:`
   - write `bindings/swift/release-candidate.json` with exactly `{"run_id": <run-id>, "commit": "<the run's 40-hex head sha>", "sha256": "<zip sha256>"}`
   - commit only those two files, then run the checklist (items 1–7).
3. **Merge** the release PR (owner review, then git-ops). Nothing else may land on `main` between the candidate commit and the tag (section 5).
4. **Tag** (release agent): `git tag -a vX.Y.Z -m "polyjose X.Y.Z"` on the merged commit, then `git push origin vX.Y.Z`. Then, with the owner's go-ahead, run the tag-mode dispatch **from the tag ref**: `gh workflow run release.yml --repo bharathkontham/polyjose --ref vX.Y.Z -f mode=tag -f tag=vX.Y.Z`. It builds and tests nothing again (ADR 0068 §1). Its `candidate` job takes every artifact (the crate, `@polyjose/node`, `@polyjose/wasm`, the Maven repository and the Apple zip) from the candidate run recorded in `bindings/swift/release-candidate.json`. [`candidate.sh`](scripts/release/candidate.sh) first checks that the run is a successful `workflow_dispatch` of `release.yml` in this repository at the recorded commit, and that the tag differs from that commit only by the tree rule (section 5). Only the `.crate` is re-packaged at the tag, without a compile, and it must equal the candidate's except `.cargo_vcs_info.json`. Then the run signs in `release-signing`, attests the reused bytes, and creates the draft.
5. **Check the draft** (release agent): the tag run is green, and `gh release view vX.Y.Z --repo bharathkontham/polyjose --json isDraft,assets` shows a draft with every asset. The draft is verified once, by `publish.yml`'s `assets` job, which every publish job needs (ADR 0068 §3). It runs [`verify-draft.sh`](scripts/release/verify-draft.sh), which checks `SHA256SUMS.asc` against the committed key and every asset against `SHA256SUMS`. A local verification is no longer part of the routine. It stays available as a manual tool, in a fresh directory (listing a draft needs push access):
   ```sh
   d=$(mktemp -d)
   gh release download vX.Y.Z --repo bharathkontham/polyjose --dir "$d"
   scripts/release/verify-draft.sh "$d" vX.Y.Z .github/keys/polyjose-release.asc D41352A0F5B7FA339E036C6B097272B7A3B1FFE6
   for f in "$d"/*; do gh attestation verify "$f" --repo bharathkontham/polyjose; done
   ```
6. **Dry run, only if the publish path changed** (ADR 0068 §3). The last tag that published successfully is the latest non-draft release, because the `github` job un-drafts only after every registry job is green:
   ```sh
   last=$(gh release list --repo bharathkontham/polyjose --exclude-drafts --limit 1 --json tagName --jq '.[0].tagName')
   git diff --quiet "$last" vX.Y.Z -- .github/workflows/publish.yml scripts/release/ && echo "skip the dry run" || echo "run the dry run"
   ```
   - **Skipped** when that `git diff --quiet` holds: neither `publish.yml` nor `scripts/release/` changed. Go straight to Gate 3. Its per-job approvals let the owner stop after the first failure, and a fix ships as the next patch (section 5).
   - **Otherwise, run it once** (owner's go-ahead), on the real draft, from the tag ref: `gh workflow run publish.yml --repo bharathkontham/polyjose --ref vX.Y.Z -f tag=vX.Y.Z -f dry_run=true`. Leave `bootstrap` at its default, `false`: crates.io and npm authenticate by OIDC. Even a dry run waits in `publish`, so the owner approves each job. Every job must be green. If the dry run exposes a workflow bug, the fix ships under the next patch tag (section 5).
7. **Gate 3** (owner only): the same dispatch with `-f dry_run=false`, approving each `publish` job in turn: `crates` → `npm` (`@polyjose/node`, which holds the native addons of all 8 targets, then `@polyjose/wasm`) → `maven` (upload, polled until `VALIDATED`; its log prints the deployment id) → `github` (un-drafts the release, which makes SPM live). The `spm` job then resolves and builds the package at the tag.
8. **Maven Central Portal** (owner): Deployments → the printed deployment id → check it → **Publish**.
9. **Docs**: the release agent opens a `polyjose-docs` PR (version, changelog, install snippets) for git-ops, and writes the session summary in the brain.

Optional: `publish.yml` also accepts a disposable `dryrun-vX.Y.Z[-N]` draft, with `dry_run: true` only, and unsigned assets are allowed there.

## 5. Rules the workflows enforce

- **A `v*` tag is never moved, deleted or re-pushed,** and `release.yml` refuses to re-release a tag. If a tag run, the dry run or a publish job fails because of a bug, the fix ships as the next patch version.
- `bindings/swift/release-candidate.json` has exactly the keys `run_id`, `commit` and `sha256`. Between the candidate commit and the tag, only `Package.swift`'s `url:`/`checksum:` lines and that file may change (the tree rule), since the tag run reuses every candidate artifact. Otherwise, re-run the candidate and re-record both files.
- Candidate artifacts expire after about 90 days (GitHub's default retention; the workflows set none), and the tag run needs all of them. If the candidate is older, re-run it before tagging.
- `publish.yml` re-runs are idempotent on crates.io and npm: a version already published with the same bytes is skipped, and one with other bytes fails. A Maven re-upload creates a second deployment, which the owner drops in the Portal.
