# Dependabot & `cargo-vet` Automation Architecture and Debugging Guide

This document explains how RefineID's central Dependabot controller works, why each safety boundary exists, how `cargo-vet` supply-chain verification integrates with automated updates, and where to look first when diagnosing or modifying the system.

> **Core design rule:** Fail closed on ambiguity, stay silent while waiting on healthy automation, and alert the maintainer **once** (with actionable context) when human judgment is genuinely required.

---

## 1. Architecture Overview

Dependency updates are intentionally split across two trust boundaries:

1. **Target repositories (`refineid/core`, `refineid/unix`, `refineid/windows`, `refineid/android`, `refineid/apple`, `refineid/java`)**:
   - Run **unprivileged `pull_request` verification workflows** (`dependabot-verify.yml`, `check.yml`, `dependabot-verify-actions.yml`).
   - Never hold merge credentials or write access to `main`.
   - Bind the exact verified commit SHA (and, for `cargo-vet` refreshes, the SHA-256 digest of the refreshed `imports.lock` manifest) into a literal GitHub Actions step name so the controller can verify provenance without trusting PR branch code.
   - Run a daily `refresh-vet-imports.yml` workflow (`04:00 UTC`) that refreshes upstream `cargo-vet` audit imports on `main` and triggers bounded verifier reruns on open `waiting-for-vet` Cargo PRs.

2. **Central controller (`refineid/.github`)**:
   - Runs strictly on `refs/heads/main` via [.github/workflows/dependabot-controller.yml](../.github/workflows/dependabot-controller.yml) every 3 hours (`cron: '7 */3 * * *'`) or on manual `workflow_dispatch`.
   - **`plan` job** (zero secrets): runs the full controller unit and denial test suite (`scripts/test_dependabot_reconcile.py`) before any target repository is touched, then outputs the validated repository matrix and `dry_run` flag.
   - **`reconcile` job** (matrix per repository, serialized via `concurrency: dependabot-controller-<repo>`, running inside the `main`-only `automerge` Environment): mints a short-lived **single-repository** GitHub App installation token and runs [scripts/dependabot_reconcile.py](../scripts/dependabot_reconcile.py) against [policy/dependabot-policy.json](../policy/dependabot-policy.json).
   - **`report` job**: opens or updates a single deduplicated `dependabot-controller` issue in `refineid/.github` if `plan` or `reconcile` fails on a non-dry-run sweep.

```mermaid
flowchart TD
  DB["Dependabot opens PR in target repo"] --> VR["Target repo pull_request verifier (unprivileged)"]
  VR -->|"Build + tests + cargo-vet"| ST["Step name binds verified SHA (+ manifest SHA)"]
  VR -->|"If imports.lock refreshed"| ART["Upload vet-imports-<sha>-a<attempt>-<manifest> artifact"]
  VR -->|"If unvetted crates have 0 or stale upstream audits"| NLV["Step: Cargo-vet upstream coverage: needs-local-vet (...)"]

  CTRL["dependabot-controller.yml (every 3h on .github main)"] --> PLAN["plan: run unit/denial tests (no secrets)"]
  PLAN --> REC["reconcile (per repo, single-repo App token)"]
  REC -->|"Evaluates invariants, diff, cooldown, checks, vet"| DEC{"Decision"}

  DEC -->|"Eligible"| MERGE["Optional CAS createCommitOnBranch (imports.lock) -> CAS squash merge"]
  DEC -->|"Stale"| UPD["CAS PUT /pulls/{n}/update-branch (bounded, tracked)"]
  DEC -->|"Waiting (CI active or active-upstream vet)"| WAIT["Silent waiting-for-vet label (no email)"]
  DEC -->|"Review / Blocked (major, sensitive, needs-local-vet, failure)"| ALERT["Apply label + single deduplicated maintainer alert"]
```

---

## 2. Credential and Permission Model

Every credential boundary in [.github/workflows/dependabot-controller.yml](../.github/workflows/dependabot-controller.yml) is intentionally narrow:

- **Default fail-closed dry-run token (`app_token_ro`)**: If `dry_run != 'false'`, the workflow mints a strictly read-only token (`actions: read`, `contents: read`, `issues: read`, `metadata: read`, `pull-requests: read`) and invokes `dependabot_reconcile.py` without `--apply`.
- **Enforce token (`app_token_rw`)**: Only when `dry_run == 'false'` inside the `main`-only `automerge` Environment, the workflow mints a token scoped to **one single target repository** (`repositories: ${{ matrix.repo }}`) with:
  - `actions: read` (inspect workflow runs, job steps, and download `vet-imports-*` artifacts)
  - `contents: write` (create signed `imports.lock` commits via GraphQL `createCommitOnBranch`, update PR branches, delete merged branches)
  - `issues: write` (manage labels and deduplicated alert/tracking comments)
  - `metadata: read`
  - `pull-requests: write` (squash-merge and branch update)
  - `workflows: write` (required by GitHub to merge Dependabot PRs that update `.github/workflows/*.yml` files)
- **`PUBLIC_GH_TOKEN`**: Passed as `github.token` (from `.github`) strictly for read-only lookups against public upstream GitHub Action repositories when verifying pinned action tags. Never sent to target repositories.
- **Per-repository blast radius**: If an ambiguous write error, main-branch race, or rate-limit failure occurs on one repository, the controller sets `halt_repo=True` for that repository only (`fail-fast: false` on the matrix), preventing cascading mistakes without blocking unrelated repositories.

---

## 3. Policy File (`policy/dependabot-policy.json`)

[policy/dependabot-policy.json](../policy/dependabot-policy.json) is strictly schema-validated at startup by `validate_policy()` in [scripts/dependabot_reconcile.py](../scripts/dependabot_reconcile.py). Any unknown key, wrong type, invalid regex, or malformed switch aborts the run before any API write.

Key global knobs:

| Key | Current Value | Purpose |
| --- | --- | --- |
| `mode` | `"enforce"` | Global mode; `"dry-run"` forces read-only evaluation even with `--apply`. |
| `app_bot_login` | `"refineid-dependabot-automerge[bot]"` | Exact GitHub App bot login recognized as the controller for tracking comments, alerts, base-merge commits, and `[dependabot skip]` commits. |
| `dependabot_bot_id` / `dependabot_login` | `49699333` / `"dependabot[bot]"` | Immutable numeric user ID + login required on the Dependabot root commit. |
| `allowed_committer_logins` | `["web-flow", "dependabot[bot]"]` | Committer allowlist on verified commits. |
| `max_commits_per_pr` | `1` | Dependabot PRs must have 1 root commit (plus strictly verified controller base-merge commits; see Section 5). |
| `max_files_per_pr` | `10` | Safety cap on changed files per auto-mergeable PR. |
| `max_merges_per_repo_per_sweep` | `1` | Serializes merges to at most 1 per repo per 3-hour sweep so each subsequent PR re-verifies against the newly landed `main`. |
| `max_rebases_per_pr` | `3` | Maximum controller-initiated `PUT /update-branch` attempts per PR before escalating to `Blocked`. |
| `rebase_timeout_hours` | `12` | If a branch update stalls without resolving within 12 hours, escalate rather than looping forever. |
| `persistent_unknown_hours` | `24` | Grace period before a persistent `Unknown` evaluation escalates to an alert. |
| `cooldown_days` | `7` | Minimum soak period after the Dependabot commit timestamp before auto-merge (mitigates newly published compromised releases). |
| `cooldown_supersede_grace_days` | `12` | Grace window for superseded/drifting cooldown checks so quiet PRs do not spam early. |
| `allowed_update_types` | `semver-patch`, `semver-minor` | Major updates always route to `Review` (`dependency-major`). |
| `disallow_zero_major` / `allow_zero_major_patch` | `true` / `true` | In SemVer `0.x.y`, `0.x -> 0.(x+1)` is treated as breaking (`Review`), while `0.x.y -> 0.x.(y+1)` patch bumps remain auto-mergeable. |
| `disallow_prerelease` | `true` | Prerelease versions (`-alpha`, `-rc`, etc.) always require human review. |
| `manual_review_package_patterns` | Regex list | Security-sensitive crates/artifacts (crypto primitives, TLS, X.509/PKCS, smart-card/PC/SC, EU DSS, BouncyCastle, AGP/Kotlin/Play Publisher) always route to `Review`, never auto-merge. |

Per-repository settings (`repositories.<owner/repo>`):

- `object_format`: `"sha256"` (all RefineID product repos use SHA-256 Git object IDs — 64 hex chars; the controller also supports `"sha1"` 40-char repos).
- `allow_triage` / `allow_automerge`: Independent kill switches per repository.
- `ecosystems.<name>`:
  - `branch_prefix`: Must match the PR's head branch (e.g. `dependabot/cargo/`).
  - `verifier_workflow_path`: Exact workflow file path on `main` whose `workflow_id` must own the passing run.
  - `required_jobs`: Exact job names that must all succeed on the same checked SHA.
  - `step_sha_pattern`: Regex matching the verifier's SHA-binding step name (with optional `manifest <sha256>` capture for Cargo `imports.lock` refreshes).
  - `allowed_file_patterns` (Cargo/Gradle/Maven) or `allowed_workflow_files` / `allowed_workflow_write_permissions` / `excluded_workflow_files` (GitHub Actions).
  - `vet_store_paths` (optional, e.g. Android's three native crates): Explicit list of `supply-chain` directories when a repository has multiple Cargo workspaces.

---

## 4. End-to-End PR Evaluation Pipeline

For every open PR in a target repository, `evaluate_pr()` in [scripts/dependabot_reconcile.py](../scripts/dependabot_reconcile.py) runs a strict ordered gauntlet:

1. **Eligibility & PR invariants (`_check_pr_invariants`)**:
   - Must be open, non-draft, authored by `dependabot[bot]` (`id == 49699333`), targeting `default_branch` (`main`), from the same repository (not a fork), on a branch matching a configured ecosystem `branch_prefix`.
   - Any human hold label (`do-not-merge`, `hold`, `manual-review`) immediately forces `Review` and prevents both auto-merge and branch updates.
2. **Commit-chain verification (`_validate_commits`)**:
   - Single-commit PR: commit 0 must be authored by `dependabot[bot]` (`id == 49699333`), committed by `web-flow` or `dependabot[bot]`, have `verification.verified == True`, and have exactly 1 parent.
   - Multi-commit PR: allowed **only** if commit 0 is a verified Dependabot root commit and every subsequent commit (up to `max_rebases_per_pr`) is a strictly verified controller base-branch merge commit (Section 5), or ends with a recognized interrupted `[dependabot skip]` `imports.lock` commit (which escalates fail-closed; Section 6.3).
   - Any other multi-commit chain, unsigned commit, or unapproved author routes to `Review`.
3. **Freshness & staleness checks**:
   - Checks PR base commit, commit parent(s), GitHub `mergeable` / `mergeable_state`, and whether any `supply-chain/` file changed on `main` since the PR's base commit (`vet_store_updated_on_main`).
   - If the PR is behind `main` or `supply-chain/` changed on `main` (and no hard review blocker requires human eyes first), the PR is classified `Stale` so the controller updates the branch before evaluating mergeability.
4. **File allowlist & full net-diff semantic verification**:
   - Even when controller base-merge commits exist on the branch, the controller verifies the **entire net PR diff against `main`** (`GET /pulls/{n}/files` + blob reads at `head_sha` and `main_sha`).
   - Every changed file must match `allowed_file_patterns` (or `allowed_workflow_files`). For example, Cargo PRs that also edit `Cargo.toml` (version spec changes / major bumps) automatically route to `Review` because `Cargo.toml` is outside `^Cargo\.lock$`.
   - **Cargo verifier**: Parses old and new `Cargo.lock`, verifies the exact package(s) declared in the Dependabot metadata/title match the actual version delta, rejects undeclared transitive additions/removals/graph mutations, rejects missing/tampered checksums, rejects sensitive packages, and checks SemVer rules.
   - **GitHub Actions verifier**: Parses YAML workflows (verified against both stdlib fallback parser and PyYAML), enforces full 40-char commit SHA pinning, cross-checks the `# vX.Y.Z` comment against the upstream repository's actual git tag/commit via `PUBLIC_GH_TOKEN`, rejects any new or widened `permissions:` (except explicitly allowlisted entries like `codeql.yml` `security-events: write`), rejects custom runners or suspicious expression injection, and refuses auto-merge on `excluded_workflow_files` (such as verifier or release workflows).
   - **Gradle verifier**: Parses `gradle/libs.versions.toml`, normalizes catalog aliases, verifies plugin/library version deltas against declared Dependabot metadata and sensitive-package patterns.
   - **Maven verifier**: Parses `pom.xml`, verifies only allowed version property/dependency deltas changed without introducing repositories, plugins, or sensitive artifacts.
5. **Verifier workflow run & step-name SHA provenance**:
   - Resolves the canonical `workflow_id` for `verifier_workflow_path` from the repository's default branch.
   - Finds the latest `pull_request` run for that `workflow_id` on `head_sha`.
   - If the run is still queued/in-progress (or within the 15-minute `STALE_NOT_STARTED_GRACE_MINUTES` window), returns `Waiting` silently.
   - Checks every job in `required_jobs`:
     - All must exist (no duplicate jobs) and complete `success`.
     - If a job failed strictly in a known infrastructure setup step (`PRE_VERIFICATION_SETUP_STEPS`, such as `Set up JDK`, `Install cargo-vet`, `Rust cache`), the controller treats it as a transient pre-verification setup failure rather than immediately blaming the dependency update.
     - Every required job must have a passing step matching `step_sha_pattern` whose captured `<sha>` matches across all jobs and matches GitHub's tested merge/head commit.
6. **Cooldown check**:
   - Requires `cooldown_days` (7 days) elapsed since the Dependabot commit timestamp before `Eligible`. During cooldown, the PR stays silently `Waiting` (zero alerts).

---

## 5. Branch Updates: Why `PUT /pulls/{n}/update-branch` Replaced `@dependabot rebase`

### Why bot `@dependabot rebase` comments do not work

Dependabot explicitly rejects `@dependabot rebase` comments posted by GitHub Apps with:

> *"Sorry, only users with push access can use that command."*

Even when the GitHub App has `contents: write` and `pull-requests: write`, Dependabot checks for a *human user* with push permission, so automated `@dependabot rebase` comments silently stall forever.

### How the controller updates stale branches safely

Instead of commenting `@dependabot rebase`, the controller calls GitHub's server-side CAS branch update endpoint:

```http
PUT /repos/{owner}/{repo}/pulls/{pull_number}/update-branch
Content-Type: application/json

{ "expected_head_sha": "<current_head_sha>" }
```

Safety invariants enforced around every update:

1. **Durable reservation before write**: Before issuing `PUT /update-branch`, the controller appends an entry `{"head": "<sha>", "at": "<iso>", "mode": "update-branch"}` to its hidden tracking comment (`<!-- dependabot-controller-rebase:v1 ... -->`). If the `PUT` fails (e.g. HTTP 422 merge conflict or rate limit), it rolls back the reservation (and escalates HTTP 422 conflicts directly to `Blocked` / `dependency-failed` instead of retrying).
2. **Bounded budget**: Combines verified controller base-merge commits in Git history with durable `"mode": "update-branch"` tracker entries (`total_updates = max(branch_update_commits, len(ub_reqs))`) against `max_rebases_per_pr` (`3`). Legacy rejected `@dependabot rebase` tracker entries without `"mode": "update-branch"` are ignored so older PRs self-heal.
3. **Strict merge-commit verification (`_is_verified_controller_base_merge`)**: On subsequent sweeps, the controller accepts a multi-commit PR **only** when every post-root commit satisfies ALL of:
   - `author.login == policy["app_bot_login"]`
   - `committer.login == "web-flow"` and `verification.verified == True`
   - `commit.message` starts with exact headline `Merge branch '<default_branch>' into <head_ref>`
   - Exactly 2 parents: `parents[0] == prev_sha` and `parents[1]` is an ancestor of `main` (verified via GitHub's compare API).
   - And the full net PR diff against `main` is still verified end-to-end.
4. **Linear history on `main`**: Every repository enforces **squash-only merges** (`allow_squash_merge=true`, `allow_merge_commit=false`, `allow_rebase_merge=false`). When the PR squash-merges via `PUT /merge`, the temporary base-merge commit(s) disappear into a single linear, signed squash commit authored by `dependabot[bot]` with a trailer-free commit message (`commit_message: ""`).

---

## 6. `cargo-vet` Integration

Cargo dependencies must pass `cargo vet` before merge. Two hard design rules govern this integration:

1. **Trust boundary preservation**: Automation **never** edits `supply-chain/config.toml` (exemptions/policies) or `supply-chain/audits.toml` (local audits / `[[trusted.*]]` entries). Only `supply-chain/imports.lock` (a cached lock of upstream audits from the configured registries in `config.toml`) may be refreshed automatically.
2. **Relevant alerts only**: Waiting on a crate that Mozilla or Google routinely audits should be completely silent; waiting forever on a crate that has never been audited upstream is wasted time and should be flagged immediately.

### 6.1 3-Class Upstream Coverage Triage

When `verify-vet` runs on a Cargo Dependabot PR (`dependabot-verify.yml` in `core`/`unix`/`windows`, `check.yml` in `android`), it executes `cargo vet` (allowing `imports.lock` refresh in memory/working tree while keeping `config.toml` and `audits.toml` untouched):

- **If `cargo vet` succeeds**:
  - Computes the diff of `imports.lock` (across all configured stores on multi-store repos like `android`).
  - Uploads the `vet-imports-<sha>-a<attempt>-<manifest_sha>` artifact containing `manifest.json` and any changed `imports.lock` file(s).
  - Runs the SHA-binding marker step:
    `Verify Dependabot pull request on <sha> manifest <manifest_sha>`
  - Skips the `needs-local-vet` step.
- **If `cargo vet` reports unvetted dependencies (`exit code != 0`, valid JSON `failures` array)**:
  - The job still exits `0` (so GitHub does not send raw red-X spam emails on every push) and skips the `Verify Dependabot pull request on ...` step (so the controller will **never** treat it as merge-eligible).
  - Runs `classify_upstream_coverage()`, which reads the `[imports.*]` URLs from `supply-chain/config.toml`, enforces an exact `https://raw.githubusercontent.com/...` host allowlist, fetches each upstream `audits.toml` with strict HTTP 200 / EOF / size checks, and classifies every unvetted `(crate, target_version)` into one of three classes:

| Class | Definition | Step Emitted by `verify-vet` | Controller Decision & Label | Daily `refresh-vet-imports.yml` |
| --- | --- | --- | --- | --- |
| **1. `active`** | At least one upstream registry has an audit or `[[trusted.*]]` entry on the **same breaking SemVer train** (same major for `>=1.0`, same minor for `0.x`, same patch for `0.0.x`). | None (`needs-local-vet` step skipped) | **`Waiting`** + `waiting-for-vet` (silent, zero emails) | Re-checks daily at `04:00 UTC` until upstream audit lands. |
| **2. `never`** | **0** upstream audits or trust entries for that crate across all configured registries. | `Cargo-vet upstream coverage: needs-local-vet (<crate>@<ver>:never)` | **`Review`** + `needs-local-vet` + single deduplicated maintainer alert | Skipped (no wasted daily reruns). |
| **3. `stale`** | Upstream audits exist, but **only on an older breaking train** (e.g. `walkdir` last audited at `2.3.3` vs `3.1.1`, or `jni` at `0.21.1` vs `0.22.5`). | `Cargo-vet upstream coverage: needs-local-vet (<crate>@<ver>:stale:<latest>)` | **`Review`** + `needs-local-vet` + single deduplicated maintainer alert | Skipped (no wasted daily reruns). |

- **Fail-safe on registry lookup errors**: If fetching any upstream `audits.toml` fails transiently (HTTP 503, timeout, parse error), the classifier logs a `::warning::` and defaults to `waiting-for-vet` rather than generating false `needs-local-vet` alerts during a GitHub CDN hiccup.
- **Multi-store aggregation (Android)**: On repositories with multiple `supply-chain/` stores (`native/refineid-android-core`, `native/refineid-rapp-android`, `native/refineid-doc-sign-android`), `classify_upstream_coverage()` aggregates findings across all stores using per-store deduplication so store order never affects the triage output.
- **Controller parsing**: The controller parses `VET_NEEDS_LOCAL_STEP_RE` (`^Cargo-vet upstream coverage: needs-local-vet \((?P<detail>...)\)$`) **strictly inside the `verify-vet` job** (ignoring any other job), appending `needs_local_vet:<detail>` to `review_reasons` and applying the `needs-local-vet` label.

### 6.2 Handling `needs-local-vet` Crates (Native `cargo-vet` Patterns)

When a PR receives `needs-local-vet`, prefer native `cargo-vet` mechanisms over ad-hoc exemptions:

1. **Dev-only / test-only crates from a well-known publisher**: Add a scoped `[[trusted.<crate>]]` entry in `supply-chain/audits.toml` with `criteria = "safe-to-run"` (for example, `[[trusted.trybuild]]` for `dtolnay`). Note: `cargo-vet` 0.10 checks crates.io `published_by`; crates published via crates.io Trusted Publishing (GitHub Actions OIDC) have `published_by = null`, so `[[trusted.*]]` only matches crates with a numeric publisher `user-id`.
2. **Small, clean runtime or dev-only deltas**: Review the full crate diff and record a signed `[[audits.<crate>]]` delta entry (`delta = "old -> new"`) in `supply-chain/audits.toml` (`safe-to-deploy` for runtime crates, `safe-to-run` for dev-only crates). Because `audits.toml` is append-only, delta audits can land on `main` ahead of the Dependabot PR without breaking `cargo vet --locked`.
3. **Unwanted major rewrites in internal tooling**: Close the PR with `@dependabot ignore this major version` and document the reason in the closing comment (e.g. keeping internal `tools/xtask` on pure safe Rust `walkdir 2.5.1` rather than adopting an `unsafe`-heavy `3.x` syscall rewrite).
4. **Always prune obsolete exemptions**: After merging an update that removes transitive crates, run `cargo vet prune` and `cargo vet --locked` to keep `supply-chain/config.toml` minimal.

### 6.3 M2 `imports.lock` Artifact Refresh and CAS Auto-Merge

When a Cargo PR passes `verify-vet` with a refreshed `imports.lock` artifact and satisfies all auto-merge gates (`Decision.ELIGIBLE`):

1. **Artifact provenance verification**:
   - The controller finds the exact artifact named `vet-imports-<head_sha>-a<run_attempt>-<manifest_sha>` attached to the verified workflow run.
   - Downloads the ZIP while enforcing an exact redirect host allowlist (`.blob.core.windows.net`, `.githubusercontent.com`), max compressed size (`5 MiB`), max uncompressed size (`10 MiB`), and max file count (`32`).
   - Verifies `SHA-256(manifest.json) == manifest_sha` (matching the `<manifest>` bound in `verify-vet`'s step name!), validates every relative path against the repository's configured `vet_store_paths` (`*/imports.lock` only — never `config.toml` or `audits.toml`), and verifies every file's SHA-256 against `manifest.json`.
2. **Diff against live `main`**:
   - Reads each `imports.lock` at live `main_sha`. Only files whose bytes actually differ from `main` are queued for commit.
3. **CAS commit via GraphQL `createCommitOnBranch`**:
   - If `changed_vet_files` is non-empty, commits them onto the PR's head branch using `expectedHeadOid = head_sha` and exact commit headline:
     `Refresh cargo-vet imports.lock for vetted update [dependabot skip]`
   - GitHub automatically signs commits created via `createCommitOnBranch`.
   - The `[dependabot skip]` token prevents Dependabot from treating the commit as a human edit and abandoning the PR.
4. **Post-commit head-SHA sync & pre-merge revalidation**:
   - Immediately after `createCommitOnBranch`, GitHub's REST `GET /repos/{owner}/{repo}/pulls/{n}` can lag behind GraphQL by 1–3 seconds and temporarily return the pre-commit `head.sha`.
   - The controller loops up to `5` attempts (`2.0s` sleep) **only** when `pushed_vet_commit` is true, no hold/ineligibility appeared, and `pr_now.head.sha == result.head_sha` (exact pre-commit SHA). Any third unexpected SHA, added `hold` label, or `main` branch advancement aborts immediately with `halt_repo = True`.
5. **CAS squash-merge (`PUT /pulls/{n}/merge`)**:
   - Merges with `sha = merge_target_sha` (the newly created commit OID), `merge_method = "squash"`, `commit_title = "<title> (#<n>)"`, and `commit_message = ""` (trailer-free).
   - **Never force-resets on failure**: If an error occurs after `createCommitOnBranch` and before merge completes, the controller intentionally leaves the `[dependabot skip]` commit in place and aborts. On the next sweep, `_is_verified_interrupted_vet_commit()` recognizes it and escalates fail-closed (`recovered_interrupted_vet_imports_commit`, `branch_update_requires_manual_rebase`) so a human inspects and resolves it cleanly.

---

## 7. Decisions, Labels, and Alert Deduplication

### Decisions (`class Decision`)

| Decision | Meaning | Controller Action |
| --- | --- | --- |
| `Eligible` | Passed every invariant, diff, verifier, vet, and cooldown gate. | Optional CAS `imports.lock` commit → CAS squash-merge (max 1 per repo per sweep) → clean managed labels. |
| `Stale` | Behind `main` or `supply-chain/` updated on `main`, and no human-only review blocker prevents branch refresh. | CAS `PUT /pulls/{n}/update-branch` (up to `max_rebases_per_pr = 3`), tracked in hidden comment. |
| `Waiting` | CI still running, within cooldown window, or waiting on active upstream `cargo-vet` audit. | Silent; syncs `waiting-for-vet` label when appropriate. Zero comments/emails. |
| `Review` | Requires maintainer judgment (major update, sensitive package, `Cargo.toml` edit, `needs-local-vet`, human hold label). | Syncs `needs-local-vet` / `dependency-major` / `dependency-review` label + posts/patches one deduplicated alert. |
| `Blocked` | Verification failed, merge conflict (HTTP 422), rebase budget exhausted, or interrupted vet commit. | Syncs `dependency-failed` label + posts/patches one deduplicated alert. |
| `Unknown` | Transient API/mergeable state or pre-merge race. | Stays silent until `persistent_unknown_hours` (24h), then alerts once. |
| `Ineligible` | Not a managed Dependabot PR (human PR, draft, fork, unsupported branch). | Ignored completely. |

### Labels

| Label | Managed By | Meaning |
| --- | --- | --- |
| `waiting-for-vet` | Controller | Passed build checks; silently waiting on active upstream `cargo-vet` audit. Picked up by daily `refresh-vet-imports.yml`. |
| `needs-local-vet` | Controller | Unvetted crate(s) have **0** (`never`) or **older-train-only** (`stale`) upstream audits; needs local audit, `[[trusted.*]]`, or close/ignore. Skipped by `refresh-vet-imports.yml`. |
| `dependency-review` | Controller | Requires manual review (sensitive package, `Cargo.toml` change, excluded workflow, etc.). |
| `dependency-major` | Controller | SemVer major update (or breaking `0.x` minor update) held for maintainer review. |
| `dependency-failed` | Controller | Build/test failure, merge conflict, or exhausted branch-update retries. |
| `do-not-merge`, `hold`, `manual-review` | Human only | Immediately halts auto-merge, branch updates, and `refresh-vet-imports.yml` reruns on that PR. |

### Alert Deduplication

To prevent mailbox spam, the controller maintains **at most one** alert comment per PR, identified by the hidden HTML marker `<!-- dependabot-controller-alert:v1 ... -->`:

- **First alert**: Created with `@<maintainer>` so GitHub sends one email notification.
- **Subsequent changes (reason/state updates)**: Patched **in place** via `PATCH /issues/comments/{id}` *without* creating a new comment (so GitHub sends **no** second email).
- **Silent wait suppression**: If CI is still running or the PR is in `waiting-for-vet`, alert creation is deferred so transient states never trigger premature pings.

---

## 8. Troubleshooting & Debugging Guide

Use this table as the first stop when something fails or behaves unexpectedly.

### Symptom: A Cargo PR is stuck in `waiting-for-vet` forever
- **Check**: Open the latest `verify-vet` job log on the PR and inspect the `Run cargo-vet` output and the `Cargo-vet upstream coverage: needs-local-vet (...)` step.
- **Common causes**:
  1. The crate truly has an active upstream auditor (`mozilla`, `google`, etc.) that simply hasn't published the latest delta yet — expected behavior, wait for `refresh-vet-imports.yml`.
  2. The crate has `[[trusted.<crate>]]` in `audits.toml`, **but** the new version was published via crates.io Trusted Publishing (OIDC), which sets `published_by = null` on crates.io — `cargo-vet` 0.10 cannot match `user-id` against `null`, so it waits for an explicit audit.
  3. An upstream `raw.githubusercontent.com` lookup failed transiently (`HTTP 503`), causing `classify_upstream_coverage()` to fail safe to `waiting-for-vet`. Re-run the `verify-vet` job.

### Symptom: A PR got `needs-local-vet` even though the main crate is actively audited upstream
- **Check**: Read the parenthesized detail in the step name, e.g. `needs-local-vet (r-efi@7.2.0:stale:6.0.0)`.
- **Root cause**: A **transitive** dependency pulled by the bump is `never` or `stale` upstream (for example, `getrandom 0.4.4` pulling `r-efi 7.2.0` while upstream last audited `r-efi 6.0.0`).
- **Fix**: Audit the transitive crate (`r-efi 6.0.0 -> 7.2.0`) in `supply-chain/audits.toml` on `main`, then let the controller update the PR branch; the PR will automatically revert to silent `waiting-for-vet` for the main crate.

### Symptom: Controller printed `pr_state_changed_before_merge` or `recovered_interrupted_vet_imports_commit`
- **Where to look**: [scripts/dependabot_reconcile.py](../scripts/dependabot_reconcile.py) around `create_commit_on_branch` and the `max_merge_attempts` loop (`apply_decision()`).
- **Root cause**: After `createCommitOnBranch` pushes `Refresh cargo-vet imports.lock for vetted update [dependabot skip]`, the merge was aborted (either REST `pulls/{n}.head.sha` lagged beyond the 5×2s retry window, `main` advanced mid-flight, or a human added a `hold` label).
- **Fix**: Inspect the PR — if CI is green on the `[dependabot skip]` head commit and the diff contains only Dependabot's update + `imports.lock`, squash-merge it manually (with `--body ""` so commit trailers are not added). **Never** add force-reset (`PATCH /git/refs/...`) logic to the controller; fail-closed escalation is intentional.

### Symptom: Controller says `multi_commit_pr` or `commit_1_untrusted_author`
- **Where to look**: `_validate_commits()` and `_is_verified_controller_base_merge()` in [scripts/dependabot_reconcile.py](../scripts/dependabot_reconcile.py).
- **Root cause**: Someone (a human or another bot) pushed a manual commit or used GitHub's "Update branch" button as a human user on a Dependabot PR, or `PUT /update-branch` exceeded `max_rebases_per_pr` (`3`).
- **Fix**: Either comment `@dependabot rebase` as a human maintainer with push access (Dependabot will recreate a clean single-commit branch) or review and squash-merge manually.

### Symptom: `verify-vet` failed with `HTTP 503 Backend.max_conn reached`
- **Root cause**: Transient GitHub raw CDN (`raw.githubusercontent.com`) throttling while `cargo vet` fetched upstream `audits.toml` files.
- **Fix**: Re-run the failed `verify-vet` job (`gh run rerun <run_id> --repo <owner/repo> --failed`). The controller does **not** immediately blame the dependency on transient infrastructure errors; `verify-vet` itself retries once after 5s before failing closed.

### Symptom: `PUT /merge` rejected with commit-policy / ruleset error
- **Root cause**: Target repository rulesets require signed commits, linear history (squash-only), no trailers (`Co-authored-by:`, `Signed-off-by:`, etc.), and author email matching either the maintainer or `49699333+dependabot[bot]@users.noreply.github.com`.
- **Check**: Confirm the repository has `allow_squash_merge=true`, `allow_merge_commit=false`, `allow_rebase_merge=false`, and that `PUT /merge` sends `commit_message: ""` (the default GitHub squash message includes `Co-authored-by:` trailers when multiple commits exist on the PR branch!).

### Guardrails — Do **Not** Weaken These When Fixing Bugs
- **Never** let the controller edit `supply-chain/config.toml` or `supply-chain/audits.toml`.
- **Never** force-push or force-reset PR branches from the controller.
- **Never** trust PR-branch workflow code without binding `workflow_id` to `main`'s `verifier_workflow_path` and binding the exact SHA in the job step name.
- **Never** add `@dependabot rebase` comments from the GitHub App (Dependabot always rejects bot callers).
- **Never** bypass `test_dependabot_reconcile.py` — every fix to `dependabot_reconcile.py` must add a matching regression test.

---

## 9. Onboarding a New Repository or Ecosystem

1. **Target repository settings**:
   - Enable squash-only merges (`allow_squash_merge=true`, `allow_merge_commit=false`, `allow_rebase_merge=false`, `delete_branch_on_merge=true`).
   - Install the `refineid-dependabot-automerge` GitHub App on the repository.
   - Add unprivileged `pull_request` verifier workflow(s) emitting `Verify Dependabot pull request on ${{ github.sha }}` (and, for Rust repos, `verify-vet` with the 3-class triage classifier, `vet-imports-*` artifact upload, and `refresh-vet-imports.yml`).
   - Add `.github/workflows/dependabot-overdue.yml`.
2. **Central controller (`refineid/.github`)**:
   - Add the repository entry in [policy/dependabot-policy.json](../policy/dependabot-policy.json) with `"allow_triage": true`, `"allow_automerge": false` first (staging in triage-only mode).
   - Add the repo name to the validated matrix allowlist in [.github/workflows/dependabot-controller.yml](../.github/workflows/dependabot-controller.yml) (both `workflow_dispatch.inputs.repository.options` and `plan`'s `repos` list).
   - Run `dependabot-controller.yml` with `dry_run=true` on the new repository and inspect every evaluation row before flipping `"allow_automerge": true`.
3. **Tests**:
   - Run the full suite locally:
     ```bash
     PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -v
     ```
   - Verify both with PyYAML installed and with the built-in stdlib YAML parser fallback.
