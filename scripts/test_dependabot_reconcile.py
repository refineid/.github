# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit, security-denial, race, and write-path tests for dependabot_reconcile.py."""

from __future__ import annotations

import copy
import dataclasses
import datetime as dt
import json
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dependabot_reconcile as dr  # noqa: E402

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "dependabot-policy.json"

MAIN_SHA = "a" * 64
OTHER_MAIN_SHA = "e" * 64
HEAD_SHA = "b" * 64
HEAD_SHA_2 = "f" * 64
MERGE_SHA = "c" * 64
LANDED_SHA = "d" * 64
BLOB_OLD_SHA = "1" * 64
BLOB_NEW_SHA = "2" * 64

SHA1_MAIN = "a" * 40
SHA1_HEAD = "b" * 40
SHA1_MERGE = "c" * 40
SHA1_LANDED = "d" * 40

ACTION_OLD_SHA = "1" * 40
ACTION_NEW_SHA = "2" * 40
ACTION_TAG_OBJ_SHA = "3" * 40

CKSUM_SERDE_OLD = "0" * 64
CKSUM_SERDE_NEW = "1" * 64
CKSUM_RING = "2" * 64
CKSUM_ITOA_OLD = "3" * 64
CKSUM_ITOA_NEW = "4" * 64

NOW_UTC = dt.datetime(2026, 12, 13, 18, 0, 0, tzinfo=dt.timezone.utc)

VALID_CARGO_LOCK_OLD = f"""version = 4

[[package]]
name = "refineid-app"
version = "0.1.0"
dependencies = [
 "serde 1.0.219",
]

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_OLD}"

[[package]]
name = "ring"
version = "0.17.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_RING}"
"""

VALID_CARGO_LOCK_NEW = f"""version = 4

[[package]]
name = "refineid-app"
version = "0.1.0"
dependencies = [
 "serde 1.0.220",
]

[[package]]
name = "serde"
version = "1.0.220"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_NEW}"

[[package]]
name = "ring"
version = "0.17.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_RING}"
"""

VALID_GRADLE_OLD = """[versions]
junit = "4.13.1"
okhttp = "5.5.0"

[libraries]
junit = { module = "junit:junit", version.ref = "junit" }
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }

[plugins]
spotless = { id = "com.diffplug.spotless", version = "8.12.0" }
"""

VALID_GRADLE_NEW = """[versions]
junit = "4.13.2"
okhttp = "5.5.0"

[libraries]
junit = { module = "junit:junit", version.ref = "junit" }
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }

[plugins]
spotless = { id = "com.diffplug.spotless", version = "8.12.0" }
"""

READONLY_WF_OLD = f"""name: core-quality
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  quality:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{ACTION_OLD_SHA} # v7.0.0
      - run: echo ok
"""

READONLY_WF_NEW = f"""name: core-quality
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  quality:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{ACTION_NEW_SHA} # v7.0.1
      - run: echo ok
"""


def _load_live_policy() -> dict[str, Any]:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def _make_test_policy() -> dict[str, Any]:
    """Decoupled behavioral fixture independent of live operational switches in dependabot-policy.json."""
    pol = _load_live_policy()
    pol["mode"] = "enforce"
    for rcfg in pol["repositories"].values():
        rcfg["allow_triage"] = True
        rcfg["allow_automerge"] = True
    return pol


class FakeClient:
    """Strict mock client supporting ordered read sequences and fail-closed write assertions."""

    def __init__(
        self,
        json_map: dict[str, Any] | None = None,
        json_sequences: dict[str, list[Any]] | None = None,
        public_json: dict[str, Any] | None = None,
        pages: dict[str, list[Any]] | None = None,
        envelopes: dict[tuple[str, str], list[Any]] | None = None,
        envelope_sequences: dict[tuple[str, str], list[list[Any]]] | None = None,
        tree_blobs: dict[tuple[str, str, str], Any] | None = None,
        write_handlers: dict[tuple[str, str], Any] | None = None,
    ) -> None:
        self.json_map = json_map or {}
        self.json_sequences = {k: list(v) for k, v in (json_sequences or {}).items()}
        self.public_json = public_json or {}
        self.pages = pages or {}
        self.envelopes = envelopes or {}
        self.envelope_sequences = {k: list(v) for k, v in (envelope_sequences or {}).items()}
        self.tree_blobs = tree_blobs or {}
        self.write_handlers = write_handlers or {}
        self.writes: list[tuple[str, str, dict[str, Any] | None]] = []

    def _resolve(self, val: Any) -> Any:
        if isinstance(val, Exception):
            raise val
        return copy.deepcopy(val)

    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any:
        if path in self.json_sequences and self.json_sequences[path]:
            item = (
                self.json_sequences[path].pop(0)
                if len(self.json_sequences[path]) > 1
                else self.json_sequences[path][0]
            )
            return self._resolve(item)
        if path not in self.json_map:
            raise AssertionError(f"Unexpected GET {path}")
        return self._resolve(self.json_map[path])

    def get_public_json(self, path: str) -> Any:
        if path not in self.public_json:
            raise dr.GitHubApiError("GET", path, 404, "Not Found")
        return self._resolve(self.public_json[path])

    def paginate(self, path: str, max_pages: int = 20) -> list[Any]:
        if path not in self.pages:
            raise AssertionError(f"Unexpected paginate {path}")
        return self._resolve(self.pages[path])

    def paginate_envelope(self, path: str, key: str, max_pages: int = 20) -> list[Any]:
        ek = (path, key)
        if ek in self.envelope_sequences and self.envelope_sequences[ek]:
            item = (
                self.envelope_sequences[ek].pop(0)
                if len(self.envelope_sequences[ek]) > 1
                else self.envelope_sequences[ek][0]
            )
            return self._resolve(item)
        if ek not in self.envelopes:
            raise AssertionError(f"Unexpected paginate_envelope {path}[{key}]")
        return self._resolve(self.envelopes[ek])

    def get_tree_blob_text(self, repo: str, commit_sha: str, file_path: str) -> tuple[str, str, str]:
        key = (repo, commit_sha, file_path)
        if key not in self.tree_blobs:
            raise AssertionError(f"Unexpected get_tree_blob_text {key}")
        val = self.tree_blobs[key]
        if isinstance(val, Exception):
            raise val
        return val

    def request_json(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        self.writes.append((method, path, copy.deepcopy(payload)))
        key = (method, path)
        if key not in self.write_handlers:
            raise AssertionError(f"Unexpected unconfigured write: {method} {path} payload={payload}")
        handler = self.write_handlers[key]
        if isinstance(handler, Exception):
            raise handler
        if callable(handler):
            return handler(payload)
        return copy.deepcopy(handler)


def _commit_msg(
    name: str = "serde",
    version: str = "1.0.220",
    update_type: str = "version-update:semver-patch",
) -> str:
    return (
        f"Bump {name} to {version}\n\n"
        "---\n"
        "updated-dependencies:\n"
        f"- dependency-name: {name}\n"
        f"  dependency-version: \"{version}\"\n"
        f"  update-type: {update_type}\n"
        "...\n\n"
        "Signed-off-by: dependabot[bot] <support@github.com>\n"
    )


def _make_pr(
    *,
    repo: str = "refineid/core",
    number: int = 10,
    branch: str = "dependabot/cargo/serde-1.0.220",
    head_sha: str = HEAD_SHA,
    base_sha: str = MAIN_SHA,
    base_ref: str = "main",
    merge_commit_sha: str | None = MERGE_SHA,
    head_repo: str | None = None,
    author_id: int = 49699333,
    author_login: str = "dependabot[bot]",
    mergeable: bool | None = True,
    labels: list[str] | None = None,
    assignees: list[str] | None = None,
    commits: int = 1,
    changed_files: int = 1,
    draft: bool = False,
    state: str = "open",
    updated_at: str = "2026-12-13T17:30:00Z",
) -> dict[str, Any]:
    return {
        "number": number,
        "state": state,
        "draft": draft,
        "html_url": f"https://github.com/{repo}/pull/{number}",
        "user": {"id": author_id, "login": author_login},
        "head": {"sha": head_sha, "ref": branch, "repo": {"full_name": head_repo or repo}},
        "base": {"sha": base_sha, "ref": base_ref, "repo": {"full_name": repo}},
        "merge_commit_sha": merge_commit_sha,
        "mergeable": mergeable,
        "labels": [{"name": n} for n in (labels or [])],
        "assignees": [{"login": a} for a in (assignees or [])],
        "commits": commits,
        "changed_files": changed_files,
        "updated_at": updated_at,
    }


def _make_commit(
    *,
    sha: str = HEAD_SHA,
    parent_sha: str = MAIN_SHA,
    msg: str | None = None,
    author_id: int = 49699333,
    author_login: str = "dependabot[bot]",
    committer_login: str = "web-flow",
    verified: bool = True,
    date: str = "2026-12-13T17:00:00Z",
) -> dict[str, Any]:
    return {
        "sha": sha,
        "author": {"id": author_id, "login": author_login},
        "committer": {"login": committer_login},
        "parents": [{"sha": parent_sha}],
        "commit": {
            "message": msg or _commit_msg(),
            "committer": {"date": date},
            "verification": {"verified": verified},
        },
    }


def _make_cargo_eligible_client(
    *,
    repo: str = "refineid/core",
    pr_num: int = 10,
    main_sha: str = MAIN_SHA,
    head_sha: str = HEAD_SHA,
    merge_sha: str = MERGE_SHA,
    landed_sha: str = LANDED_SHA,
    pr: dict[str, Any] | None = None,
    write_handlers: dict[tuple[str, str], Any] | None = None,
) -> tuple[FakeClient, dict[str, Any]]:
    pr_obj = pr or _make_pr(
        repo=repo, number=pr_num, head_sha=head_sha, base_sha=main_sha, merge_commit_sha=merge_sha
    )
    run_obj = {
        "id": 9001,
        "run_number": 42,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "event": "pull_request",
        "head_branch": pr_obj["head"]["ref"],
        "head_sha": head_sha,
        "head_repository": {"full_name": repo},
        "pull_requests": [{"number": pr_num}],
        "html_url": f"https://github.com/{repo}/actions/runs/9001",
    }
    job_obj = {
        "name": "verify-cargo",
        "conclusion": "success",
        "steps": [
            {"name": f"Verify Dependabot pull request on {merge_sha}", "conclusion": "success"}
        ],
    }
    vet_job_obj = {
        "name": "verify-vet",
        "conclusion": "success",
        "steps": [
            {"name": f"Verify Dependabot pull request on {merge_sha}", "conclusion": "success"}
        ],
    }
    client = FakeClient(
        json_map={
            f"repos/{repo}/git/ref/heads/main": {"object": {"sha": main_sha}},
            f"repos/{repo}/pulls/{pr_num}": pr_obj,
            f"repos/{repo}/git/commits/{merge_sha}": {
                "sha": merge_sha,
                "parents": [{"sha": main_sha}, {"sha": head_sha}],
            },
            f"repos/{repo}/git/commits/{landed_sha}": {
                "sha": landed_sha,
                "parents": [{"sha": main_sha}],
            },
        },
        pages={
            f"repos/{repo}/pulls?state=open&base=main": [pr_obj],
            f"repos/{repo}/pulls/{pr_num}/commits": [_make_commit(sha=head_sha, parent_sha=main_sha)],
            f"repos/{repo}/pulls/{pr_num}/files": [
                {"filename": "Cargo.lock", "status": "modified", "changes": 4, "sha": BLOB_NEW_SHA}
            ],
        },
        envelopes={
            (f"repos/{repo}/actions/workflows", "workflows"): [
                {"id": 101, "path": ".github/workflows/dependabot-verify.yml", "state": "active"}
            ],
            (f"repos/{repo}/actions/workflows/101/runs?event=pull_request&head_sha={head_sha}", "workflow_runs"): [
                run_obj
            ],
            (f"repos/{repo}/actions/runs/9001/attempts/1/jobs", "jobs"): [job_obj, vet_job_obj],
        },
        tree_blobs={
            (repo, main_sha, "Cargo.lock"): ("100644", BLOB_OLD_SHA, VALID_CARGO_LOCK_OLD),
            (repo, head_sha, "Cargo.lock"): ("100644", BLOB_NEW_SHA, VALID_CARGO_LOCK_NEW),
        },
        write_handlers=write_handlers,
    )
    return client, pr_obj


class DependabotReconcileTests(unittest.TestCase):
    # --- P2-11 & P2-17: Live Policy Validation (decoupled from behavioral tests) ---

    def test_live_policy_validates_and_rejects_malformed_switches(self) -> None:
        live = _load_live_policy()
        dr.validate_policy(live)

        bad_bool = copy.deepcopy(live)
        bad_bool["repositories"]["refineid/core"]["allow_automerge"] = "false"
        with self.assertRaises(dr.PolicyValidationError):
            dr.validate_policy(bad_bool)

        bad_schema = copy.deepcopy(live)
        bad_schema["schema_version"] = 2
        with self.assertRaises(dr.PolicyValidationError):
            dr.validate_policy(bad_schema)

        bad_mode = copy.deepcopy(live)
        bad_mode["mode"] = "yolo"
        with self.assertRaises(dr.PolicyValidationError):
            dr.validate_policy(bad_mode)

        bad_eco = copy.deepcopy(live)
        bad_eco["repositories"]["refineid/core"]["ecosystems"]["npm"] = bad_eco["repositories"]["refineid/core"]["ecosystems"]["cargo"]
        with self.assertRaises(dr.PolicyValidationError):
            dr.validate_policy(bad_eco)

    # --- P1-1, P1-2, P1-3: Guarded Merge, Freshness Races, Pre-Merge Run Re-Check, Ambiguous Merge ---

    def test_eligible_sha256_lockfile_patch_and_guarded_squash_merge(self) -> None:
        policy = _make_test_policy()
        client, pr = _make_cargo_eligible_client(
            pr=_make_pr(labels=["dependency-failed"]),
            write_handlers={
                ("PUT", "repos/refineid/core/pulls/10/merge"): {"merged": True, "sha": LANDED_SHA},
                ("DELETE", "repos/refineid/core/issues/10/labels/dependency-failed"): None,
            },
        )
        res = dr.evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(res.decision, dr.Decision.ELIGIBLE)
        self.assertEqual(res.verifier_run_id, 9001)
        self.assertEqual(res.verifier_run_attempt, 1)

        outcome = dr.apply_decision(client, policy, res, merges_in_repo=0, ensured_labels=set(), now_utc=NOW_UTC)
        self.assertTrue(outcome.merge_consumed)
        self.assertFalse(outcome.halt_repo)
        self.assertIsNone(outcome.error)
        self.assertEqual(outcome.result.applied_action, f"merged ({LANDED_SHA[:12]})")
        self.assertEqual(
            [(m, p) for m, p, _ in client.writes],
            [
                ("PUT", "repos/refineid/core/pulls/10/merge"),
                ("DELETE", "repos/refineid/core/issues/10/labels/dependency-failed"),
            ],
        )

    def test_freshness_race_hold_retarget_and_pre_merge_verifier_rerun(self) -> None:
        policy = _make_test_policy()
        # 1. Maintainer adds "HoLd" between initial and fresh reads.
        c_hold, pr = _make_cargo_eligible_client()
        c_hold.json_sequences["repos/refineid/core/pulls/10"] = [_make_pr(labels=["HoLd"])]
        r_hold = dr.evaluate_pr(
            c_hold, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_hold.decision, dr.Decision.REVIEW)
        self.assertIn("human_hold_label:hold", r_hold.reasons)

        # 2. PR retargeted from main to release between reads.
        c_base, pr2 = _make_cargo_eligible_client()
        c_base.json_sequences["repos/refineid/core/pulls/10"] = [_make_pr(base_ref="release")]
        r_base = dr.evaluate_pr(
            c_base, policy, "refineid/core", pr2, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_base.decision, dr.Decision.INELIGIBLE)
        self.assertIn("wrong_base_branch:release", r_base.reasons)

        # 3. Verifier switches to attempt 2 in_progress between evaluate_pr() and apply_decision() -> aborts before PUT!
        c_run, pr3 = _make_cargo_eligible_client()
        r_elig = dr.evaluate_pr(
            c_run, policy, "refineid/core", pr3, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_elig.decision, dr.Decision.ELIGIBLE)
        runs_key = (f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}", "workflow_runs")
        rerun = copy.deepcopy(c_run.envelopes[runs_key][0])
        rerun.update({"run_attempt": 2, "status": "in_progress", "conclusion": None})
        c_run.envelopes[runs_key] = [rerun]
        outcome = dr.apply_decision(c_run, policy, r_elig, 0, set(), now_utc=NOW_UTC)
        self.assertFalse(outcome.merge_consumed)
        self.assertEqual(outcome.result.decision, dr.Decision.WAITING)
        self.assertIn("pre_merge_verifier_run_changed", outcome.result.reasons)
        self.assertEqual(c_run.writes, [])

    def test_post_merge_incident_skips_cleanup_and_ambiguous_merge_halts_repo(self) -> None:
        policy = _make_test_policy()
        # 1. Post-merge parent mismatch with existing `dependency-failed` label -> halts repo AND skips DELETE!
        pr1 = _make_pr(number=10, labels=["dependency-failed"])
        pr2 = _make_pr(number=11, head_sha=HEAD_SHA_2, merge_commit_sha="9" * 64)
        c_mis, _ = _make_cargo_eligible_client(
            pr=pr1,
            write_handlers={
                ("PUT", "repos/refineid/core/pulls/10/merge"): {"merged": True, "sha": LANDED_SHA},
            },
        )
        c_mis.pages["repos/refineid/core/pulls?state=open&base=main"] = [pr1, pr2]
        c_mis.json_map[f"repos/refineid/core/git/commits/{LANDED_SHA}"] = {
            "sha": LANDED_SHA, "parents": [{"sha": OTHER_MAIN_SHA}],
        }
        results, errors = dr.reconcile_all(
            c_mis, policy, apply=True, only_repos={"refineid/core"}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("CRITICAL: Post-merge parent mismatch", errors[0])
        self.assertEqual(results[1].reasons, ("repo_halted_after_earlier_incident",))
        # No DELETE label write was executed after halt_repo!
        self.assertEqual([(m, p) for m, p, _ in c_mis.writes], [("PUT", "repos/refineid/core/pulls/10/merge")])

        # 2. Ambiguous PUT timeout AND merged=false both consume merge budget & halt repo!
        for label, handler in (
            ("timeout", TimeoutError("socket timed out")),
            ("merged_false", {"merged": False, "message": "conflict"}),
        ):
            with self.subTest(case=label):
                c_amb, _ = _make_cargo_eligible_client(
                    pr=pr1, write_handlers={("PUT", "repos/refineid/core/pulls/10/merge"): handler}
                )
                c_amb.pages["repos/refineid/core/pulls?state=open&base=main"] = [pr1, pr2]
                res_amb, errs_amb = dr.reconcile_all(
                    c_amb, policy, apply=True, only_repos={"refineid/core"}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0
                )
                self.assertEqual(len(errs_amb), 1)
                self.assertEqual(res_amb[0].decision, dr.Decision.UNKNOWN)
                self.assertEqual(res_amb[1].reasons, ("repo_halted_after_earlier_incident",))

    # --- P1-2: Concurrent Main Change Requires Rebase Before Inspection Passes ---

    def test_concurrent_main_edit_detected_via_commit_parent_behind_main(self) -> None:
        policy = _make_test_policy()
        # PR was based on MAIN_SHA, then OTHER_MAIN_SHA changed workflow permissions on main.
        # Even if base_sha & synthetic merge commit were refreshed to OTHER_MAIN_SHA, commit_parent_sha != OTHER_MAIN_SHA -> STALE!
        pr = _make_pr(base_sha=OTHER_MAIN_SHA, merge_commit_sha=MERGE_SHA)
        client, _ = _make_cargo_eligible_client(pr=pr, main_sha=OTHER_MAIN_SHA)
        # Commit's parent is still MAIN_SHA (not OTHER_MAIN_SHA).
        client.pages["repos/refineid/core/pulls/10/commits"] = [_make_commit(sha=HEAD_SHA, parent_sha=MAIN_SHA)]
        client.tree_blobs[("refineid/core", MAIN_SHA, "Cargo.lock")] = ("100644", BLOB_OLD_SHA, VALID_CARGO_LOCK_OLD)
        res = dr.evaluate_pr(
            client, policy, "refineid/core", pr, OTHER_MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(res.decision, dr.Decision.STALE)
        self.assertTrue(any(r.startswith("pr_commit_parent_behind_main:") for r in res.reasons))
        self.assertFalse(any("cargo_lock_" in r for r in res.reasons))

    # --- P1-3 & P1-6: Gradle Catalog Verification & Alias Normalization ---

    def test_gradle_catalog_verifier_alias_normalization_plugins_and_inline_versions(self) -> None:
        policy = _make_test_policy()
        sensitive = [dr.re.compile(p) for p in policy["manual_review_package_patterns"]]
        allowed = set(policy["allowed_update_types"])

        # 1. Valid patch bump.
        reasons, matched = dr.inspect_gradle_catalog_delta(
            VALID_GRADLE_OLD, VALID_GRADLE_NEW,
            [dr.DependencyChange("junit:junit", "4.13.2", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertEqual(reasons, [])
        self.assertEqual(matched, {"junit:junit"})

        # 2. Gradle AliasNormalizer bypass attempt: `safe-lib` vs `safe_lib` referencing sensitive Bouncy Castle!
        alias_old = """[versions]
safe-lib = "1.2.3"

[libraries]
ordinary = { module = "com.example:ordinary", version.ref = "safe-lib" }
bc = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "safe_lib" }
"""
        alias_new = alias_old.replace('safe-lib = "1.2.3"', 'safe-lib = "1.2.4"')
        r_alias, _ = dr.inspect_gradle_catalog_delta(
            alias_old, alias_new,
            [dr.DependencyChange("com.example:ordinary", "1.2.4", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertTrue(any("gradle_catalog_sensitive_package_changed:org.bouncycastle:bcprov-jdk18on" in r for r in r_alias))
        self.assertTrue(any("gradle_catalog_undeclared_dependency_changed:org.bouncycastle:bcprov-jdk18on" in r for r in r_alias))

        # 3. Inline plugin version bump verified cleanly.
        plug_new = VALID_GRADLE_OLD.replace('version = "8.12.0"', 'version = "8.12.1"')
        r_plug, m_plug = dr.inspect_gradle_catalog_delta(
            VALID_GRADLE_OLD, plug_new,
            [dr.DependencyChange("com.diffplug.spotless", "8.12.1", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertEqual(r_plug, [])
        self.assertEqual(m_plug, {"com.diffplug.spotless"})

    # --- P1-4 & P1-5: Cargo.lock Dependency Graph, Checksum Format, & Metadata Mismatch ---

    def test_cargo_lock_verifier_catches_dep_graph_tamper_bad_checksum_and_major_mismatch(self) -> None:
        policy = _make_test_policy()
        sensitive = [dr.re.compile(p) for p in policy["manual_review_package_patterns"]]
        allowed = set(policy["allowed_update_types"])

        # 1. Adding dependency on existing `ring` inside bumped `serde` MUST be rejected!
        added_dep = VALID_CARGO_LOCK_NEW.replace(
            f'checksum = "{CKSUM_SERDE_NEW}"',
            f'checksum = "{CKSUM_SERDE_NEW}"\ndependencies = [\n "ring",\n]',
        )
        r_add, _ = dr.inspect_cargo_lock_delta(
            VALID_CARGO_LOCK_OLD, added_dep,
            [dr.DependencyChange("serde", "1.0.220", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertIn("cargo_lock_dependency_graph_changed:serde", r_add)

        # 2. Removing workspace package's dependency on `serde` MUST be rejected!
        removed_dep = VALID_CARGO_LOCK_NEW.replace('dependencies = [\n "serde 1.0.220",\n]', "dependencies = []")
        r_rem, _ = dr.inspect_cargo_lock_delta(
            VALID_CARGO_LOCK_OLD, removed_dep,
            [dr.DependencyChange("serde", "1.0.220", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertIn("cargo_lock_deps_changed_without_version_bump:refineid-app@0.1.0", r_rem)

        # 3. Non-hex registry checksum `"invalid"` MUST be rejected!
        bad_ck = VALID_CARGO_LOCK_NEW.replace(CKSUM_SERDE_NEW, "invalid")
        r_ck, _ = dr.inspect_cargo_lock_delta(
            VALID_CARGO_LOCK_OLD, bad_ck,
            [dr.DependencyChange("serde", "1.0.220", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertIn("cargo_lock_invalid_checksum:serde", r_ck)

        # 4. Checksum-only change on unchanged sensitive `ring` MUST be rejected!
        ring_ck = VALID_CARGO_LOCK_NEW.replace(CKSUM_RING, "9" * 64)
        r_ring, _ = dr.inspect_cargo_lock_delta(
            VALID_CARGO_LOCK_OLD, ring_ck,
            [dr.DependencyChange("serde", "1.0.220", "version-update:semver-patch")],
            sensitive, allowed, True, True,
        )
        self.assertIn("cargo_lock_sensitive_package_changed:ring", r_ring)
        self.assertIn("cargo_lock_checksum_changed_without_version_bump:ring@0.17.8", r_ring)

    # --- P1-1 & P1-4: Actions Tag Verification, YAML-Escaped Secrets, & Strict Runner Allowlist ---

    def test_actions_tag_verification_rejects_conflicting_comment_tag_and_escaped_secrets_and_custom_runner(self) -> None:
        # 1. Conflicting comment tag (# v8.0.0) when metadata declares 7.0.1 MUST be rejected!
        wf_major_comment = READONLY_WF_NEW.replace("# v7.0.1", "# v8.0.0")
        ok, _, pins = dr.verify_workflow_uses_only_change(READONLY_WF_OLD, wf_major_comment)
        self.assertTrue(ok)
        fake = FakeClient(
            public_json={
                "repos/actions/checkout/git/ref/tags/v7.0.1": {"object": {"type": "commit", "sha": "9" * 40}},
                "repos/actions/checkout/git/ref/tags/v8.0.0": {"object": {"type": "commit", "sha": ACTION_NEW_SHA}},
                "repos/actions/checkout/git/ref/tags/v7.0.0": {"object": {"type": "commit", "sha": ACTION_OLD_SHA}},
            }
        )
        pin_reasons, matched = dr.verify_action_pin_changes(
            fake,
            pins,
            [dr.DependencyChange("actions/checkout", "7.0.1", "version-update:semver-patch")],
            {"version-update:semver-patch", "version-update:semver-minor"},
            True,
            True,
        )
        self.assertEqual(matched, set())
        self.assertTrue(any("action_comment_tag_mismatch:" in r for r in pin_reasons))

        # 2. YAML unicode-escaped secret expression `"\u0024{{ secrets.API_KEY }}"` MUST be rejected!
        esc_wf_old = READONLY_WF_OLD + '      - run: "\\u0024{{ secrets.API_KEY }}"\n'
        esc_wf_new = READONLY_WF_NEW + '      - run: "\\u0024{{ secrets.API_KEY }}"\n'
        ok_esc, reason_esc, _ = dr.verify_workflow_uses_only_change(esc_wf_old, esc_wf_new)
        self.assertFalse(ok_esc)
        self.assertEqual(reason_esc, "old_workflow_references_secrets")

        # 3. Ordinary YAML comment mentioning secrets does NOT falsely reject!
        cmt_old = READONLY_WF_OLD + "      # note: ${{ secrets.NOT_AN_EXPR }} in comment\n"
        cmt_new = READONLY_WF_NEW + "      # note: ${{ secrets.NOT_AN_EXPR }} in comment\n"
        ok_cmt, _, _ = dr.verify_workflow_uses_only_change(cmt_old, cmt_new)
        self.assertTrue(ok_cmt)

        # 4. Custom runner label `ubuntu-private` MUST be rejected!
        priv_r_old = READONLY_WF_OLD.replace("ubuntu-latest", "ubuntu-private")
        priv_r_new = READONLY_WF_NEW.replace("ubuntu-latest", "ubuntu-private")
        ok_r, reason_r, _ = dr.verify_workflow_uses_only_change(priv_r_old, priv_r_new)
        self.assertFalse(ok_r)
        self.assertEqual(reason_r, "old_workflow_unapproved_runner:quality")

        # 5. Upstream RateLimitError propagates instead of being swallowed into Review!
        fake_rl = FakeClient(
            public_json={
                "repos/actions/checkout/git/ref/tags/v7.0.1": dr.RateLimitError("GET", "tags", 429, "limit")
            }
        )
        _, _, ok_pins = dr.verify_workflow_uses_only_change(READONLY_WF_OLD, READONLY_WF_NEW)
        with self.assertRaises(dr.RateLimitError):
            dr.verify_action_pin_changes(
                fake_rl, ok_pins,
                [dr.DependencyChange("actions/checkout", "7.0.1", "version-update:semver-patch")],
                {"version-update:semver-patch"}, True, True,
            )

    # --- P2-4, P2-10, P2-11, P2-12: Rebase Tracking, Partial Recovery, Limit, & Stalled Label Preservation ---

    def test_rebase_partial_tracker_recovery_limit_and_stalled_preserves_failure_label(self) -> None:
        policy = _make_test_policy()
        stale_pr = _make_pr(labels=["dependency-failed"], base_sha=MAIN_SHA)
        stale_res = dr.EvaluationResult(
            repo="refineid/core",
            pr_number=10,
            pr_url="https://github.com/refineid/core/pull/10",
            ecosystem="cargo",
            head_sha=HEAD_SHA,
            decision=dr.Decision.STALE,
            reasons=("stale_base:1111!=2222",),
            next_action="Request Dependabot rebase onto current main",
            commit_date="2026-12-13T15:00:00Z",
            existing_labels=("dependency-failed",),
            existing_assignees=(),
        )

        # 1. Partial tracker failure recovery: plain `@dependabot rebase` exists without tracker -> recovers tracker, NO second command!
        c_rec = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(labels=[]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": OTHER_MAIN_SHA}},
            },
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {
                        "id": 500,
                        "user": {"login": policy["app_bot_login"]},
                        "body": "@dependabot rebase",
                        "created_at": "2026-12-13T17:00:00Z",
                    }
                ]
            },
            write_handlers={("POST", "repos/refineid/core/issues/10/comments"): {"id": 501}},
        )
        o_rec = dr.apply_decision(c_rec, policy, dataclasses.replace(stale_res, existing_labels=()), 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_rec.result.applied_action, "rebase already requested for head")
        # Only tracker comment posted (NOT a second `@dependabot rebase`!).
        self.assertEqual(len(c_rec.writes), 1)
        self.assertIn(dr.REBASE_STATE_PREFIX, (c_rec.writes[0][2] or {}).get("body", ""))

        # 2. Stalled rebase with existing `dependency-failed` label escalates WITHOUT deleting `dependency-failed`!
        tracker_body = f"tracking\n{dr.REBASE_STATE_PREFIX}" + json.dumps(
            {"requests": [{"head": HEAD_SHA, "at": "2026-12-13T01:00:00Z"}]}
        ) + " -->"
        c_stall = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(labels=["dependency-failed"], assignees=[policy["maintainer"]]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": OTHER_MAIN_SHA}},
            },
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {"id": 500, "user": {"login": policy["app_bot_login"]}, "body": "@dependabot rebase"},
                    {"id": 501, "user": {"login": policy["app_bot_login"]}, "body": tracker_body},
                ]
            },
            write_handlers={("POST", "repos/refineid/core/issues/10/comments"): {"id": 502}},
        )
        o_stall = dr.apply_decision(c_stall, policy, stale_res, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_stall.result.decision, dr.Decision.BLOCKED)
        self.assertTrue(any(r.startswith("rebase_stalled:") for r in o_stall.result.reasons))
        # Assert NO label DELETE occurred!
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_stall.writes))

        # 3. Reaching max_rebases_per_pr=3 escalates to BLOCKED (`rebase_limit_exceeded:3`).
        c_lim = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(head_sha=HEAD_SHA_2, labels=[], assignees=[policy["maintainer"]]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": OTHER_MAIN_SHA}},
            },
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {
                        "id": i,
                        "user": {"login": policy["app_bot_login"]},
                        "body": "@dependabot rebase",
                        "created_at": f"2026-12-13T1{i}:00:00Z",
                    }
                    for i in (1, 2, 3)
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 4},
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/10/labels"): [],
            },
        )
        o_lim = dr.apply_decision(c_lim, policy, dataclasses.replace(stale_res, head_sha=HEAD_SHA_2, existing_labels=()), 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_lim.result.decision, dr.Decision.BLOCKED)
        self.assertIn("rebase_limit_exceeded:3", o_lim.result.reasons)

    # --- P2-8, P2-10, P2-14, P2-15, P2-16, & Restored Regressions ---

    def test_blob_rate_limit_halts_repo_without_alert_writes_and_duplicate_jobs_rejected(self) -> None:
        policy = _make_test_policy()
        # 1. RateLimitError during blob fetch halts repo with ZERO alert writes!
        pr1 = _make_pr(number=10)
        pr2 = _make_pr(number=11)
        c_rl, _ = _make_cargo_eligible_client(pr=pr1)
        c_rl.pages["repos/refineid/core/pulls?state=open&base=main"] = [pr1, pr2]
        c_rl.tree_blobs[("refineid/core", HEAD_SHA, "Cargo.lock")] = dr.RateLimitError("GET", "blob", 429, "limit")
        res_rl, errs_rl = dr.reconcile_all(
            c_rl, policy, apply=True, only_repos={"refineid/core"}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0
        )
        self.assertEqual(res_rl[0].reasons, ("rate_limit_exhausted",))
        self.assertEqual(res_rl[1].reasons, ("repo_halted_after_earlier_incident",))
        self.assertEqual(c_rl.writes, [])
        self.assertEqual(len(errs_rl), 1)

        # 2. Duplicate job names `verify-cargo` (one missing SHA step) -> BLOCKED (`duplicate_required_jobs:verify-cargo`).
        c_dup, pr_dup = _make_cargo_eligible_client()
        c_dup.envelopes[("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")].append(
            {"name": "verify-cargo", "conclusion": "success", "steps": [{"name": "no sha", "conclusion": "success"}]}
        )
        r_dup = dr.evaluate_pr(
            c_dup, policy, "refineid/core", pr_dup, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_dup.decision, dr.Decision.BLOCKED)
        self.assertIn("duplicate_required_jobs:verify-cargo", r_dup.reasons)

        # 2b. Unvetted PR (verify-vet succeeds with skipped SHA step) -> silent WAITING, even after >24h!
        old_updated = (NOW_UTC - dt.timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
        pr_unvet = _make_pr(updated_at=old_updated)
        c_unvet, pr_unvet = _make_cargo_eligible_client(pr=pr_unvet)
        c_unvet.envelopes[("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
        ]
        r_unvet = dr.evaluate_pr(
            c_unvet, policy, "refineid/core", pr_unvet, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_unvet.decision, dr.Decision.WAITING)
        self.assertEqual(r_unvet.reasons, ("waiting_for_vet",))

        # 3. Refreshed PR after `mergeable: null` catches newly added `hold` label!
        pr_null = _make_pr(mergeable=None)
        c_null, _ = _make_cargo_eligible_client(pr=pr_null)
        c_null.json_sequences["repos/refineid/core/pulls/10"] = [_make_pr(mergeable=True, labels=["hold"])]
        r_null = dr.evaluate_pr(
            c_null, policy, "refineid/core", pr_null, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_null.decision, dr.Decision.REVIEW)
        self.assertIn("human_hold_label:hold", r_null.reasons)

        # 4. Persistent `mergeable: null` + review hold STILL escalates after persistent_unknown_hours!
        pr_stuck = _make_pr(mergeable=None, labels=["hold"], updated_at="2026-01-01T00:00:00Z")
        c_stuck, _ = _make_cargo_eligible_client(pr=pr_stuck)
        r_stuck = dr.evaluate_pr(
            c_stuck, policy, "refineid/core", pr_stuck, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_stuck.decision, dr.Decision.BLOCKED)
        self.assertTrue(any(r.startswith("persistent_pending_state:") for r in r_stuck.reasons))

    def test_restored_android_pr6_null_mergeable_crypto_semver_triage_switch_and_repo_isolation(self) -> None:
        policy = _make_test_policy()
        # 1. Android PR #6: null mergeable + failed CI run + crypto packages + build.gradle.kts -> BLOCKED with clickable link!
        pr6 = _make_pr(
            repo="refineid/android", number=6, branch="dependabot/gradle/gradle-dependencies-abc",
            mergeable=None, base_sha=MAIN_SHA,
        )
        c_a = FakeClient(
            json_map={"repos/refineid/android/pulls/6": pr6},
            pages={
                "repos/refineid/android/pulls/6/commits": [
                    _make_commit(
                        msg=_commit_msg("org.bouncycastle:bcprov-jdk18on", "1.87", "version-update:semver-minor")
                    )
                ],
                "repos/refineid/android/pulls/6/files": [
                    {"filename": "build.gradle.kts", "status": "modified", "changes": 2}
                ],
            },
            envelopes={
                (f"repos/refineid/android/actions/workflows/202/runs?event=pull_request&head_sha={HEAD_SHA}", "workflow_runs"): [
                    {
                        "id": 49031908472, "run_number": 5, "run_attempt": 1,
                        "status": "completed", "conclusion": "failure", "event": "pull_request",
                        "head_branch": pr6["head"]["ref"], "head_sha": HEAD_SHA,
                        "head_repository": {"full_name": "refineid/android"},
                        "pull_requests": [{"number": 6}],
                        "html_url": "https://github.com/refineid/android/actions/runs/49031908472",
                    }
                ]
            },
        )
        r6 = dr.evaluate_pr(
            c_a, policy, "refineid/android", pr6, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r6.decision, dr.Decision.BLOCKED)
        self.assertIn("verifier_run_failure", r6.reasons)
        self.assertIn("sensitive_package:org.bouncycastle:bcprov-jdk18on", r6.reasons)
        self.assertIn("file_outside_allowlist:build.gradle.kts", r6.reasons)
        self.assertEqual(r6.failed_run_url, "https://github.com/refineid/android/actions/runs/49031908472")

        # 2. allow_triage=False skips alert with zero writes!
        pol_notriage = _make_test_policy()
        pol_notriage["repositories"]["refineid/android"]["allow_triage"] = False
        o_nt = dr.apply_decision(FakeClient(), pol_notriage, r6, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_nt.result.applied_action, "skipped (allow_triage=false)")

        # 3. Spoofed human comment does NOT suppress genuine App alert (asserts actual comment POST!).
        marker = dr._status_marker(HEAD_SHA, dr.Decision.BLOCKED, r6.reasons)
        c_spoof = FakeClient(
            pages={
                "repos/refineid/android/issues/6/comments": [
                    {"id": 1, "user": {"login": "attacker"}, "body": f"spoof\n{marker}"}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/android/issues/6/assignees"): {"assignees": [{"login": policy["maintainer"]}]},
                ("POST", "repos/refineid/android/issues/6/comments"): {"id": 2},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/6/labels"): [],
            },
        )
        o_spoof = dr.apply_decision(c_spoof, policy, r6, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_spoof.result.applied_action, "alerted maintainer")
        self.assertIn(("POST", "repos/refineid/android/issues/6/comments"), [(m, p) for m, p, _ in c_spoof.writes])

        # 4. Zero-major, prerelease, and crypto patterns matrix.
        self.assertEqual(dr.classify_version("0.9.7", True, True, ecosystem="cargo"), ["zero_major_version"])
        self.assertEqual(
            dr.classify_version(
                "0.9.7",
                True,
                True,
                ecosystem="cargo",
                update_type="version-update:semver-patch",
                allow_zero_major_patch=True,
            ),
            [],
        )
        self.assertEqual(
            dr.classify_version(
                "0.0.2",
                True,
                True,
                ecosystem="cargo",
                update_type="version-update:semver-patch",
                allow_zero_major_patch=True,
            ),
            ["zero_major_version"],
        )
        self.assertEqual(
            dr.classify_version(
                "0.16.0",
                True,
                True,
                ecosystem="cargo",
                update_type="version-update:semver-minor",
                allow_zero_major_patch=True,
            ),
            ["zero_major_version"],
        )
        self.assertEqual(
            dr.classify_version_delta(
                "0.9.7", "0.9.8", disallow_zero_major=True, disallow_prerelease=True, allow_zero_major_patch=True
            ),
            ("version-update:semver-patch", []),
        )
        self.assertEqual(
            dr.classify_version_delta(
                "0.15.0", "0.16.0", disallow_zero_major=True, disallow_prerelease=True, allow_zero_major_patch=True
            ),
            ("version-update:semver-minor", ["zero_major_version"]),
        )
        self.assertEqual(
            dr.classify_version_delta(
                "0.0.1", "0.0.2", disallow_zero_major=True, disallow_prerelease=True, allow_zero_major_patch=True
            ),
            ("version-update:semver-patch", ["zero_major_version"]),
        )
        self.assertEqual(
            dr.classify_version_delta(
                "0.9.7", "1.0.0", disallow_zero_major=True, disallow_prerelease=True, allow_zero_major_patch=True
            ),
            ("version-update:semver-major", ["zero_major_version"]),
        )
        self.assertEqual(dr.classify_version("1.2.3-rc.1", True, True, ecosystem="cargo"), ["prerelease_version"])
        self.assertEqual(dr.classify_version("1.2.3-1", True, True, ecosystem="cargo"), ["prerelease_version"])
        sensitive_res = [dr.re.compile(p) for p in policy["manual_review_package_patterns"]]
        for crate in ("ring", "curve25519-dalek", "aws-lc-sys", "aes-gcm", "rustls", "bp384", "pcsc", "getrandom"):
            self.assertTrue(any(rx.search(crate) for rx in sensitive_res), crate)

        # 5. Cross-repo API failure isolation + malformed null PR summary isolation.
        c_iso = FakeClient(
            json_map={
                "repos/refineid/core/git/ref/heads/main": RuntimeError("503 down"),
                "repos/refineid/unix/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
            },
            pages={"repos/refineid/unix/pulls?state=open&base=main": [None]},
            envelopes={("repos/refineid/unix/actions/workflows", "workflows"): []},
        )
        res_iso, errs_iso = dr.reconcile_all(
            c_iso, policy, apply=False, only_repos={"refineid/core", "refineid/unix"},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(len(errs_iso), 2)
        self.assertEqual(res_iso[0].repo, "refineid/core")
        self.assertEqual(res_iso[1].repo, "refineid/unix")
        self.assertIn("pr_evaluation_error:TypeError", res_iso[1].reasons)

    def test_full_sha1_lifecycle_preflight_symlink_and_http_parser(self) -> None:
        policy = _make_test_policy()
        policy["repositories"]["refineid/core"]["object_format"] = "sha1"
        client, _ = _make_cargo_eligible_client(
            main_sha=SHA1_MAIN, head_sha=SHA1_HEAD, merge_sha=SHA1_MERGE, landed_sha=SHA1_LANDED,
            write_handlers={("PUT", "repos/refineid/core/pulls/10/merge"): {"merged": True, "sha": SHA1_LANDED}},
        )
        results, errors = dr.reconcile_all(
            client, policy, apply=True, only_repos={"refineid/core"}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0
        )
        self.assertEqual(errors, [])
        self.assertEqual(results[0].applied_action, f"merged ({SHA1_LANDED[:12]})")

        # Symlink mode 120000 rejected.
        c_sym, pr_sym = _make_cargo_eligible_client()
        c_sym.tree_blobs[("refineid/core", HEAD_SHA, "Cargo.lock")] = ("120000", BLOB_NEW_SHA, VALID_CARGO_LOCK_NEW)
        r_sym = dr.evaluate_pr(
            c_sym, _make_test_policy(), "refineid/core", pr_sym, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_sym.decision, dr.Decision.REVIEW)
        self.assertIn("disallowed_git_mode:Cargo.lock:100644->120000", r_sym.reasons)

        # HTTP response header/body parser.
        raw = 'HTTP/2 429\r\nRetry-After: 15\r\nX-RateLimit-Remaining: 0\r\nLink: <https://api.github.com/next>; rel="next"\r\n\r\n{"message":"rate limit"}'
        status, headers, body = dr._parse_http_response(raw)
        self.assertEqual(status, 429)
        self.assertEqual(headers["retry-after"], "15")
        self.assertIn("rate limit", body)


if __name__ == "__main__":
    unittest.main()
