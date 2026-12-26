# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit, security-denial, race, and write-path tests for dependabot_reconcile.py."""

from __future__ import annotations

import copy
import dataclasses
import datetime as dt
import hashlib
import io
import json
import re
import sys
import unittest
import unittest.mock
import zipfile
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
        tree_entries: dict[tuple[str, str, str], Any] | None = None,
        crates_io_published: dict[tuple[str, str], Any] | None = None,
        artifact_zips: dict[tuple[str, int], Any] | None = None,
        write_handlers: dict[tuple[str, str], Any] | None = None,
    ) -> None:
        self.json_map = json_map or {}
        self.json_sequences = {k: list(v) for k, v in (json_sequences or {}).items()}
        self.public_json = public_json or {}
        self.pages = pages or {}
        self.envelopes = envelopes or {}
        self.envelope_sequences = {k: list(v) for k, v in (envelope_sequences or {}).items()}
        self.tree_blobs = tree_blobs or {}
        self.tree_entries = tree_entries or {}
        self.crates_io_published = crates_io_published or {}
        self.artifact_zips = artifact_zips or {}
        self.write_handlers = write_handlers or {}
        self.writes: list[tuple[str, str, dict[str, Any] | None]] = []
        self.branch_commits: list[tuple[str, str, str, str, list[tuple[str, bytes]]]] = []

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

    def get_tree_entry_sha(
        self, repo: str, commit_sha: str, entry_path: str, *, expected_type: str | None = None
    ) -> str | None:
        del expected_type
        key = (repo, commit_sha, entry_path)
        if key not in self.tree_entries:
            return None
        val = self.tree_entries[key]
        if isinstance(val, Exception):
            raise val
        return val

    def get_crate_version_published_at(self, crate: str, version: str) -> dt.datetime | None:
        key = (crate, version)
        if key not in self.crates_io_published:
            return None
        val = self.crates_io_published[key]
        if isinstance(val, Exception):
            raise val
        return val

    def download_artifact_zip(self, repo: str, artifact_id: int) -> bytes:
        key = (repo, artifact_id)
        if key not in self.artifact_zips:
            raise AssertionError(f"Unexpected download_artifact_zip {key}")
        val = self.artifact_zips[key]
        if isinstance(val, Exception):
            raise val
        return val

    def create_commit_on_branch(
        self,
        repo: str,
        branch: str,
        expected_head_oid: str,
        headline: str,
        additions: list[tuple[str, bytes]],
    ) -> str:
        self.branch_commits.append((repo, branch, expected_head_oid, headline, list(additions)))
        key = ("GRAPHQL", "createCommitOnBranch")
        if key not in self.write_handlers:
            raise AssertionError(f"Unexpected unconfigured create_commit_on_branch {repo}:{branch}")
        handler = self.write_handlers[key]
        if isinstance(handler, Exception):
            raise handler
        if callable(handler):
            return handler(repo, branch, expected_head_oid, headline, additions)
        return str(handler)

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


def _make_vet_artifact_zip(
    checked_merge_sha: str,
    files: dict[str, bytes] | None = None,
) -> tuple[bytes, str]:
    file_map = files or {}
    manifest = {
        "schema_version": 1,
        "checked_merge_sha": checked_merge_sha,
        "files": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(file_map.items())},
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        for k, v in sorted(file_map.items()):
            zf.writestr(k, v)
    return buf.getvalue(), manifest_sha


def _make_cargo_eligible_client(
    *,
    repo: str = "refineid/core",
    pr_num: int = 10,
    main_sha: str = MAIN_SHA,
    head_sha: str = HEAD_SHA,
    merge_sha: str = MERGE_SHA,
    landed_sha: str = LANDED_SHA,
    pr: dict[str, Any] | None = None,
    vet_files: dict[str, bytes] | None = None,
    write_handlers: dict[tuple[str, str], Any] | None = None,
) -> tuple[FakeClient, dict[str, Any]]:
    pr_obj = pr or _make_pr(
        repo=repo, number=pr_num, head_sha=head_sha, base_sha=main_sha, merge_commit_sha=merge_sha
    )
    vet_zip, manifest_sha = _make_vet_artifact_zip(merge_sha, vet_files)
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
            {
                "name": f"Verify Dependabot pull request on {merge_sha} manifest {manifest_sha}",
                "conclusion": "success",
            }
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
            (f"repos/{repo}/actions/runs/9001/artifacts", "artifacts"): [
                {"id": 9101, "name": f"vet-imports-{merge_sha}-a1-{manifest_sha}", "expired": False}
            ],
        },
        tree_blobs={
            (repo, main_sha, "Cargo.lock"): ("100644", BLOB_OLD_SHA, VALID_CARGO_LOCK_OLD),
            (repo, head_sha, "Cargo.lock"): ("100644", BLOB_NEW_SHA, VALID_CARGO_LOCK_NEW),
        },
        artifact_zips={
            (repo, 9101): vet_zip,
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

        for bad_vpaths in (
            [],
            ["/supply-chain"],
            ["native/../supply-chain"],
            ["native/a/"],
            ["   "],
            ["native/a\\supply-chain"],
            ["native/a/supply-chain", "native/a/supply-chain"],
            ["native/a/unrelated-dir"],
        ):
            bad_vet = copy.deepcopy(live)
            bad_vet["repositories"]["refineid/android"]["ecosystems"]["cargo"]["vet_store_paths"] = bad_vpaths
            with self.assertRaises(dr.PolicyValidationError):
                dr.validate_policy(bad_vet)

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
        )

        # 1. Stale PR behind main reserves durable `update-branch` tracking BEFORE issuing `PUT /update-branch`
        #    (and ignores any legacy rejected `@dependabot rebase` tracker entry on the same head!).
        legacy_tracker = f"tracking\n{dr.REBASE_STATE_PREFIX}" + json.dumps(
            {"requests": [{"head": HEAD_SHA, "at": "2026-12-13T01:00:00Z"}]}
        ) + " -->"
        c_upd = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(labels=[]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": OTHER_MAIN_SHA}},
            },
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {"id": 500, "user": {"login": policy["app_bot_login"]}, "body": legacy_tracker},
                ]
            },
            write_handlers={
                ("PATCH", "repos/refineid/core/issues/comments/500"): {"id": 500},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): {"message": "Updating"},
            },
        )
        o_upd = dr.apply_decision(c_upd, policy, dataclasses.replace(stale_res, existing_labels=()), 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_upd.result.applied_action, "requested PR branch update")
        # Reservation PATCH happens BEFORE PUT /update-branch!
        self.assertEqual(c_upd.writes[0][0], "PATCH")
        self.assertIn('"mode":"update-branch"', (c_upd.writes[0][2] or {}).get("body", ""))
        self.assertEqual(
            c_upd.writes[1],
            ("PUT", "repos/refineid/core/pulls/10/update-branch", {"expected_head_sha": HEAD_SHA}),
        )
        self.assertFalse(any((p or {}).get("body") == "@dependabot rebase" for _, _, p in c_upd.writes if isinstance(p, dict)))

        # 2. Stalled `update-branch` request with existing `dependency-failed` label escalates WITHOUT deleting `dependency-failed`!
        tracker_body = f"tracking\n{dr.REBASE_STATE_PREFIX}" + json.dumps(
            {"requests": [{"head": HEAD_SHA, "at": "2026-12-13T01:00:00Z", "mode": "update-branch"}]}
        ) + " -->"
        c_stall = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(labels=["dependency-failed"], assignees=[policy["maintainer"]]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": OTHER_MAIN_SHA}},
            },
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {"id": 501, "user": {"login": policy["app_bot_login"]}, "body": tracker_body},
                ]
            },
            write_handlers={("POST", "repos/refineid/core/issues/10/comments"): {"id": 502}},
        )
        o_stall = dr.apply_decision(c_stall, policy, stale_res, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_stall.result.decision, dr.Decision.BLOCKED)
        self.assertTrue(any(r.startswith("branch_update_stalled:") for r in o_stall.result.reasons))
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_stall.writes))

        # 3. Reaching max_rebases_per_pr=3 (via commit history OR `update-branch` tracker after rewritten history) escalates to BLOCKED!
        for lim_case, commits_cnt, tracked_list in [
            ("commit history budget", 3, []),
            ("rewritten history tracker budget", 0, [
                {"head": "1" * 64, "at": "2026-12-13T11:00:00Z", "mode": "update-branch"},
                {"head": "2" * 64, "at": "2026-12-13T12:00:00Z", "mode": "update-branch"},
                {"head": "3" * 64, "at": "2026-12-13T13:00:00Z", "mode": "update-branch"},
            ]),
        ]:
            with self.subTest(case=lim_case):
                comments = []
                if tracked_list:
                    comments.append({
                        "id": 501,
                        "user": {"login": policy["app_bot_login"]},
                        "body": f"tracking\n{dr.REBASE_STATE_PREFIX}{json.dumps({'requests': tracked_list})} -->",
                    })
                c_lim = FakeClient(
                    json_map={
                        "repos/refineid/core/pulls/10": _make_pr(
                            head_sha=HEAD_SHA_2, labels=["dependency-failed"], assignees=[policy["maintainer"]]
                        ),
                        "repos/refineid/core/git/ref/heads/main": {"object": {"sha": OTHER_MAIN_SHA}},
                    },
                    pages={"repos/refineid/core/issues/10/comments": comments},
                    write_handlers={("POST", "repos/refineid/core/issues/10/comments"): {"id": 4}},
                )
                o_lim = dr.apply_decision(
                    c_lim,
                    policy,
                    dataclasses.replace(stale_res, head_sha=HEAD_SHA_2, branch_update_commits=commits_cnt),
                    0,
                    set(),
                    now_utc=NOW_UTC,
                )
                self.assertEqual(o_lim.result.decision, dr.Decision.BLOCKED)
                self.assertIn("branch_update_limit_exceeded:3", o_lim.result.reasons)
                self.assertFalse(any(m == "DELETE" for m, _, _ in c_lim.writes))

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
                ],
                ("repos/refineid/android/actions/runs/49031908472/attempts/1/jobs", "jobs"): [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "success"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "failure"},
                        ],
                    }
                ],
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

        # 3. Spoofed human comment does NOT suppress genuine App alert (asserts actual comment POST, zero assignee writes!).
        marker = dr._status_marker(HEAD_SHA, dr.Decision.BLOCKED, r6.reasons, r6.deps)
        c_spoof = FakeClient(
            pages={
                "repos/refineid/android/issues/6/comments": [
                    {"id": 1, "user": {"login": "attacker"}, "body": f"spoof\n{marker}"}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/android/issues/6/comments"): {"id": 2},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/6/labels"): [],
            },
        )
        o_spoof = dr.apply_decision(c_spoof, policy, r6, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_spoof.result.applied_action, "alerted maintainer")
        self.assertIn(("POST", "repos/refineid/android/issues/6/comments"), [(m, p) for m, p, _ in c_spoof.writes])
        self.assertFalse(any(p.endswith("/assignees") for _, p, _ in c_spoof.writes))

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

    def test_codeql_workflow_scoped_security_events_write_and_denials(self) -> None:
        policy = _make_test_policy()

        # 1. Policy validation denies disallowed write permissions and unlisted/excluded targets.
        for mutate in (
            lambda p: p["repositories"]["refineid/core"]["ecosystems"]["github_actions"][
                "allowed_workflow_write_permissions"
            ].update({".github/workflows/codeql.yml": ["contents"]}),
            lambda p: p["repositories"]["refineid/core"]["ecosystems"]["github_actions"][
                "allowed_workflow_write_permissions"
            ].update({".github/workflows/dependabot-overdue.yml": ["security-events"]}),
            lambda p: p["repositories"]["refineid/core"]["ecosystems"]["github_actions"][
                "allowed_workflow_write_permissions"
            ].update({".github/workflows/unlisted.yml": ["security-events"]}),
            lambda p: p["repositories"]["refineid/core"]["ecosystems"]["github_actions"][
                "allowed_workflow_write_permissions"
            ].update({".github/workflows/codeql.yml": []}),
        ):
            bad = copy.deepcopy(policy)
            mutate(bad)
            with self.assertRaises(dr.PolicyValidationError):
                dr.validate_policy(bad)

        # 2. Grouped CodeQL patch bump with job-level security-events: write is ELIGIBLE and merges cleanly!
        codeql_old = f"""name: codeql
on:
  push:
    branches: [main]
  schedule:
    - cron: '30 5 * * 1'
  workflow_dispatch:
permissions:
  contents: read
jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      packages: read
      actions: read
      contents: read
    steps:
      - uses: github/codeql-action/init@{ACTION_OLD_SHA} # v4.39.5
      - uses: github/codeql-action/analyze@{ACTION_OLD_SHA} # v4.39.5
      - uses: github/codeql-action/upload-sarif@{ACTION_OLD_SHA} # v4.39.5
"""
        codeql_new = codeql_old.replace(f"{ACTION_OLD_SHA} # v4.39.5", f"{ACTION_NEW_SHA} # v4.39.6")
        grouped_msg = (
            "Bump the codeql-action group with 3 updates\n\n"
            "---\n"
            "updated-dependencies:\n"
            "- dependency-name: github/codeql-action/init\n"
            '  dependency-version: "4.39.6"\n'
            "  update-type: version-update:semver-patch\n"
            "- dependency-name: github/codeql-action/analyze\n"
            '  dependency-version: "4.39.6"\n'
            "  update-type: version-update:semver-patch\n"
            "- dependency-name: github/codeql-action/upload-sarif\n"
            '  dependency-version: "4.39.6"\n'
            "  update-type: version-update:semver-patch\n"
            "...\n\n"
            "Signed-off-by: dependabot[bot] <support@github.com>\n"
        )
        pr_codeql = _make_pr(
            repo="refineid/core",
            number=75,
            branch="dependabot/github_actions/codeql-action-abc123",
            head_sha=HEAD_SHA,
            base_sha=MAIN_SHA,
            merge_commit_sha=MERGE_SHA,
        )
        run_obj = {
            "id": 9100,
            "run_number": 50,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "event": "pull_request",
            "head_branch": pr_codeql["head"]["ref"],
            "head_sha": HEAD_SHA,
            "head_repository": {"full_name": "refineid/core"},
            "pull_requests": [{"number": 75}],
            "html_url": "https://github.com/refineid/core/actions/runs/9100",
        }
        c_codeql = FakeClient(
            json_map={
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                "repos/refineid/core/pulls/75": pr_codeql,
                f"repos/refineid/core/git/commits/{MERGE_SHA}": {
                    "sha": MERGE_SHA,
                    "parents": [{"sha": MAIN_SHA}, {"sha": HEAD_SHA}],
                },
                f"repos/refineid/core/git/commits/{LANDED_SHA}": {
                    "sha": LANDED_SHA,
                    "parents": [{"sha": MAIN_SHA}],
                },
            },
            public_json={
                "repos/github/codeql-action/git/ref/tags/v4.39.5": {
                    "object": {"type": "tag", "sha": ACTION_TAG_OBJ_SHA}
                },
                f"repos/github/codeql-action/git/tags/{ACTION_TAG_OBJ_SHA}": {
                    "object": {"type": "commit", "sha": ACTION_OLD_SHA}
                },
                "repos/github/codeql-action/git/ref/tags/v4.39.6": {
                    "object": {"type": "commit", "sha": ACTION_NEW_SHA}
                },
            },
            pages={
                "repos/refineid/core/pulls?state=open&base=main": [pr_codeql],
                "repos/refineid/core/pulls/75/commits": [_make_commit(msg=grouped_msg)],
                "repos/refineid/core/pulls/75/files": [
                    {
                        "filename": ".github/workflows/codeql.yml",
                        "status": "modified",
                        "changes": 6,
                        "sha": BLOB_NEW_SHA,
                    }
                ],
            },
            envelopes={
                ("repos/refineid/core/actions/workflows", "workflows"): [
                    {"id": 101, "path": ".github/workflows/dependabot-verify.yml", "state": "active"}
                ],
                (
                    f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}",
                    "workflow_runs",
                ): [run_obj],
                ("repos/refineid/core/actions/runs/9100/attempts/1/jobs", "jobs"): [
                    {
                        "name": "verify-actions",
                        "conclusion": "success",
                        "steps": [
                            {
                                "name": f"Verify Dependabot pull request on {MERGE_SHA}",
                                "conclusion": "success",
                            }
                        ],
                    }
                ],
            },
            tree_blobs={
                ("refineid/core", MAIN_SHA, ".github/workflows/codeql.yml"): (
                    "100644",
                    BLOB_OLD_SHA,
                    codeql_old,
                ),
                ("refineid/core", HEAD_SHA, ".github/workflows/codeql.yml"): (
                    "100644",
                    BLOB_NEW_SHA,
                    codeql_new,
                ),
            },
            write_handlers={
                ("PUT", "repos/refineid/core/pulls/75/merge"): {"merged": True, "sha": LANDED_SHA}
            },
        )
        res_list, errs = dr.reconcile_all(
            c_codeql, policy, apply=True, only_repos={"refineid/core"}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0
        )
        self.assertEqual(errs, [])
        self.assertEqual(res_list[0].decision, dr.Decision.ELIGIBLE)
        self.assertEqual(res_list[0].applied_action, f"merged ({LANDED_SHA[:12]})")

        # 3. Denials: top-level security-events: write, job-level contents: write, and non-opted-in workflow.
        ok_unscoped, err_unscoped, _ = dr.verify_workflow_uses_only_change(codeql_old, codeql_new)
        self.assertFalse(ok_unscoped)
        self.assertEqual(err_unscoped, "old_workflow_job_permissions_not_readonly:analyze")

        top_write_old = codeql_old.replace("permissions:\n  contents: read", "permissions:\n  security-events: write")
        top_write_new = codeql_new.replace("permissions:\n  contents: read", "permissions:\n  security-events: write")
        ok_top, err_top, _ = dr.verify_workflow_uses_only_change(
            top_write_old, top_write_new, allowed_job_write_permissions=frozenset({"security-events"})
        )
        self.assertFalse(ok_top)
        self.assertEqual(err_top, "old_workflow_top_permissions_not_readonly")

        contents_write_old = codeql_old.replace("      contents: read", "      contents: write")
        contents_write_new = codeql_new.replace("      contents: read", "      contents: write")
        ok_cw, err_cw, _ = dr.verify_workflow_uses_only_change(
            contents_write_old, contents_write_new, allowed_job_write_permissions=frozenset({"security-events"})
        )
        self.assertFalse(ok_cw)
        self.assertEqual(err_cw, "old_workflow_job_permissions_not_readonly:analyze")

        # Unchanged privileged sibling job in an opted-in workflow MUST be rejected via whole-workflow validation!
        sibling_job = (
            "  publish:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "    steps:\n"
            "      - run: echo publish\n"
        )
        ok_sib, err_sib, _ = dr.verify_workflow_uses_only_change(
            codeql_old + sibling_job,
            codeql_new + sibling_job,
            allowed_job_write_permissions=frozenset({"security-events"}),
        )
        self.assertFalse(ok_sib)
        self.assertEqual(err_sib, "old_workflow_job_permissions_not_readonly:publish")

        # Top-level env secret in a read-only multi-job workflow MUST be rejected even when only_jobs is scoped!
        top_secret_old = READONLY_WF_OLD.replace(
            "jobs:\n", "env:\n  TOKEN: ${{ secrets.TOP_SECRET }}\njobs:\n"
        )
        top_secret_new = READONLY_WF_NEW.replace(
            "jobs:\n", "env:\n  TOKEN: ${{ secrets.TOP_SECRET }}\njobs:\n"
        )
        ok_ts, err_ts, _ = dr.verify_workflow_uses_only_change(top_secret_old, top_secret_new)
        self.assertFalse(ok_ts)
        self.assertEqual(err_ts, "old_workflow_references_secrets")

        # Malformed non-string permission value returns False instead of crashing with TypeError.
        self.assertFalse(dr._is_safe_permissions_map({"contents": ["read"]}))

    def test_alert_dedup_single_email_in_place_patch_and_active_ci_wait(self) -> None:
        policy = _make_test_policy()
        dep_v1 = (dr.DependencyChange("getrandom", "0.4.4", "version-update:semver-patch"),)
        dep_v2 = (dr.DependencyChange("getrandom", "0.4.5", "version-update:semver-patch"),)

        # 1. First Review alert posts a single comment (stripping stale diagnostics, zero assignee writes).
        res_initial = dr.EvaluationResult(
            repo="refineid/core",
            pr_number=69,
            pr_url="https://github.com/refineid/core/pull/69",
            ecosystem="cargo",
            head_sha=HEAD_SHA,
            decision=dr.Decision.REVIEW,
            reasons=(
                "sensitive_package:getrandom",
                "waiting_for_vet",
                f"pr_base_behind_main:{MAIN_SHA[:12]}!={OTHER_MAIN_SHA[:12]}",
                f"stale_base:{MAIN_SHA[:12]}!={OTHER_MAIN_SHA[:12]}",
            ),
            next_action="Hold for maintainer review with reason list",
            deps=dep_v1,
            existing_labels=(),
        )
        c1 = FakeClient(
            pages={"repos/refineid/core/issues/69/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/69/comments"): {"id": 100},
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/69/labels"): [],
            },
        )
        o1 = dr.apply_decision(c1, policy, res_initial, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o1.result.applied_action, "alerted maintainer")
        self.assertFalse(any(p.endswith("/assignees") for _, p, _ in c1.writes))
        posted_body = next(payload["body"] for m, p, payload in c1.writes if m == "POST" and p.endswith("/comments") and payload)
        self.assertIn("sensitive_package:getrandom", posted_body)
        self.assertNotIn("pr_base_behind_main", posted_body)
        self.assertNotIn("stale_base", posted_body)

        # 2. Main advances again -> ZERO writes!
        c2 = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 100, "user": {"login": policy["app_bot_login"]}, "body": posted_body}
                ]
            },
        )
        o2 = dr.apply_decision(
            c2,
            policy,
            dataclasses.replace(
                res_initial,
                reasons=("sensitive_package:getrandom", "waiting_for_vet", "pr_base_behind_main:1111!=2222"),
                existing_labels=("dependency-review",),
            ),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o2.result.applied_action, "labels synced (already alerted)")
        self.assertEqual(c2.writes, [])

        # 3. Dependabot rebases (HEAD_SHA -> HEAD_SHA_2) with same decision/reasons/deps (and vet clears) -> PATCH in place, no new POST!
        c3 = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 100, "user": {"login": policy["app_bot_login"]}, "body": posted_body}
                ]
            },
            write_handlers={("PATCH", "repos/refineid/core/issues/comments/100"): {"id": 100}},
        )
        o3 = dr.apply_decision(
            c3,
            policy,
            dataclasses.replace(
                res_initial,
                head_sha=HEAD_SHA_2,
                reasons=("sensitive_package:getrandom",),
                existing_labels=("dependency-review",),
            ),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o3.result.applied_action, "updated alert comment (no re-ping)")
        self.assertEqual([(m, p) for m, p, _ in c3.writes], [("PATCH", "repos/refineid/core/issues/comments/100")])

        # 4. Legacy `:reasons=` marker on same (head_sha, decision) PATCHes in place instead of re-pinging!
        legacy_body = (
            f"@{policy['maintainer']} Dependabot PR #69 is **Review** at `{HEAD_SHA[:12]}` and will not auto-merge.\n\n"
            f"Reasons:\n- `zero_major_version:getrandom@0.4.4`\n\n"
            f"<!-- refineid-automerge-status:head={HEAD_SHA}:decision=Review:reasons=abcdef012345 -->"
        )
        c4 = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 101, "user": {"login": policy["app_bot_login"]}, "body": legacy_body}
                ]
            },
            write_handlers={("PATCH", "repos/refineid/core/issues/comments/101"): {"id": 101}},
        )
        o4 = dr.apply_decision(
            c4,
            policy,
            dataclasses.replace(res_initial, existing_labels=("dependency-review",)),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o4.result.applied_action, "updated alert comment (no re-ping)")
        self.assertEqual([(m, p) for m, p, _ in c4.writes], [("PATCH", "repos/refineid/core/issues/comments/101")])

        # 5. Decision escalates Review -> Blocked OR deps change on new head -> DOES POST a new alert!
        c5 = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 100, "user": {"login": policy["app_bot_login"]}, "body": posted_body}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/core/issues/69/comments"): {"id": 102},
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/69/labels"): [],
                ("DELETE", "repos/refineid/core/issues/69/labels/dependency-review"): None,
            },
        )
        o5 = dr.apply_decision(
            c5,
            policy,
            dataclasses.replace(
                res_initial,
                decision=dr.Decision.BLOCKED,
                reasons=("verifier_run_failure", "sensitive_package:getrandom"),
                existing_labels=("dependency-review",),
            ),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o5.result.applied_action, "alerted maintainer")
        self.assertIn(("POST", "repos/refineid/core/issues/69/comments"), [(m, p) for m, p, _ in c5.writes])

        c6 = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 100, "user": {"login": policy["app_bot_login"]}, "body": posted_body}
                ]
            },
            write_handlers={("POST", "repos/refineid/core/issues/69/comments"): {"id": 103}},
        )
        o6 = dr.apply_decision(
            c6,
            policy,
            dataclasses.replace(
                res_initial,
                head_sha=HEAD_SHA_2,
                deps=dep_v2,
                existing_labels=("dependency-review",),
            ),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o6.result.applied_action, "alerted maintainer")
        self.assertEqual([(m, p) for m, p, _ in c6.writes], [("POST", "repos/refineid/core/issues/69/comments")])

        # 6. Grouped dependency addition on a new head DOES POST a new alert, and BLOCKED -> REVIEW on same head DOES POST!
        dep_added = dep_v1 + (dr.DependencyChange("r-efi", "5.2.0", "version-update:semver-minor"),)
        c6b = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 100, "user": {"login": policy["app_bot_login"]}, "body": posted_body}
                ]
            },
            write_handlers={("POST", "repos/refineid/core/issues/69/comments"): {"id": 104}},
        )
        o6b = dr.apply_decision(
            c6b,
            policy,
            dataclasses.replace(res_initial, head_sha=HEAD_SHA_2, deps=dep_added, existing_labels=("dependency-review",)),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o6b.result.applied_action, "alerted maintainer")
        self.assertEqual([(m, p) for m, p, _ in c6b.writes], [("POST", "repos/refineid/core/issues/69/comments")])

        blocked_body = (
            f"@{policy['maintainer']} Dependabot PR #69 is **Blocked** at `{HEAD_SHA[:12]}` and will not auto-merge.\n\n\n"
            f"Reasons:\n- `verifier_run_failure`\n\n"
            f"{dr._status_marker(HEAD_SHA, dr.Decision.BLOCKED, ('verifier_run_failure',), dep_v1)}"
        )
        c6c = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 105, "user": {"login": policy["app_bot_login"]}, "body": blocked_body}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/core/issues/69/comments"): {"id": 106},
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/69/labels"): [],
                ("DELETE", "repos/refineid/core/issues/69/labels/dependency-failed"): None,
            },
        )
        o6c = dr.apply_decision(
            c6c,
            policy,
            dataclasses.replace(res_initial, existing_labels=("dependency-failed",)),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o6c.result.applied_action, "alerted maintainer")
        self.assertIn(("POST", "repos/refineid/core/issues/69/comments"), [(m, p) for m, p, _ in c6c.writes])

        # 7. Persistent BLOCKED alert across 24h -> 25h -> 26h causes ZERO repeated PATCH churn!
        res_p24 = dataclasses.replace(
            res_initial,
            decision=dr.Decision.BLOCKED,
            reasons=("persistent_pending_state:24h", "verifier_run_pending:in_progress"),
            existing_labels=("dependency-failed",),
        )
        c_p24 = FakeClient(
            pages={"repos/refineid/core/issues/69/comments": []},
            write_handlers={("POST", "repos/refineid/core/issues/69/comments"): {"id": 110}},
        )
        o_p24 = dr.apply_decision(c_p24, policy, res_p24, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_p24.result.applied_action, "alerted maintainer")
        p24_body = (c_p24.writes[0][2] or {})["body"]
        self.assertIn("`persistent_pending_state`", p24_body)
        self.assertNotIn("24h", p24_body)

        c_p26 = FakeClient(
            pages={
                "repos/refineid/core/issues/69/comments": [
                    {"id": 110, "user": {"login": policy["app_bot_login"]}, "body": p24_body}
                ]
            },
        )
        o_p26 = dr.apply_decision(
            c_p26,
            policy,
            dataclasses.replace(res_p24, reasons=("persistent_pending_state:26h", "verifier_run_pending:queued")),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o_p26.result.applied_action, "labels synced (already alerted)")
        self.assertEqual(c_p26.writes, [])

        # 8. Active CI run uses run_started_at (not PR updated_at) and preserves review label without flapping!
        old_pr_ts = (NOW_UTC - dt.timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_run_ts = (NOW_UTC - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c_wait, pr_wait = _make_cargo_eligible_client(pr=_make_pr(labels=["hold", "dependency-review"], updated_at=old_pr_ts))
        runs_key = (f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}", "workflow_runs")
        c_wait.envelopes[runs_key][0].update(
            {"status": "in_progress", "conclusion": None, "run_started_at": fresh_run_ts}
        )
        r_wait = dr.evaluate_pr(
            c_wait, policy, "refineid/core", pr_wait, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_wait.decision, dr.Decision.WAITING)
        self.assertIn("verifier_run_pending:in_progress", r_wait.reasons)
        self.assertIn("human_hold_label:hold", r_wait.reasons)
        o_wait = dr.apply_decision(c_wait, policy, r_wait, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_wait.writes, [])
        self.assertIsNone(o_wait.result.applied_action)

        # Stuck verifier run (72h old run_started_at) DOES escalate even if PR updated_at is 5 minutes ago
        # and even when mergeable is also null (unknown_reasons non-empty)!
        stuck_run_ts = (NOW_UTC - dt.timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c_stuck_ci, pr_stuck_ci = _make_cargo_eligible_client(
            pr=_make_pr(labels=["hold"], mergeable=None, updated_at=fresh_run_ts)
        )
        c_stuck_ci.envelopes[runs_key][0].update(
            {"status": "in_progress", "conclusion": None, "run_started_at": stuck_run_ts}
        )
        r_stuck_ci = dr.evaluate_pr(
            c_stuck_ci, policy, "refineid/core", pr_stuck_ci, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_stuck_ci.decision, dr.Decision.BLOCKED)
        self.assertIn("persistent_pending_state:72h", r_stuck_ci.reasons)

        # Normalized verifier_run_pending is excluded from _alert_key so clearing pending across a rebase does not re-ping.
        self.assertEqual(
            dr._alert_key(dr.Decision.BLOCKED, ("merge_conflict", "verifier_run_pending:queued"), dep_v1),
            dr._alert_key(dr.Decision.BLOCKED, ("merge_conflict",), dep_v1),
        )

    def test_waiting_for_vet_and_not_started_defer_review_alerts_safely(self) -> None:
        policy = _make_test_policy()
        old_pr_ts = (NOW_UTC - dt.timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_pr_ts = (NOW_UTC - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        jobs_key = ("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")
        runs_key = (
            f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )

        # 1. Unvetted PR with Cargo.lock version mismatch (e.g. Dependabot cooldown mismatch) stays silent WAITING even >72h.
        c_mis, pr_mis = _make_cargo_eligible_client(
            pr=_make_pr(
                branch="dependabot/cargo/socket2-0.6.6",
                base_sha=MAIN_SHA,
                labels=["waiting-for-vet"],
                updated_at=old_pr_ts,
            )
        )
        c_mis.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(msg=_commit_msg("serde", "1.0.220", "version-update:semver-patch"))
        ]
        c_mis.tree_blobs[("refineid/core", HEAD_SHA, "Cargo.lock")] = (
            "100644",
            BLOB_NEW_SHA,
            VALID_CARGO_LOCK_NEW.replace('version = "1.0.220"', 'version = "1.0.221"').replace(
                '"serde 1.0.220"', '"serde 1.0.221"'
            ),
        )
        c_mis.envelopes[jobs_key][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
        ]
        r_mis = dr.evaluate_pr(
            c_mis,
            policy,
            "refineid/core",
            pr_mis,
            OTHER_MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_mis.decision, dr.Decision.WAITING)
        self.assertEqual(r_mis.next_action, "Wait silently for upstream cargo-vet audits")
        self.assertIn("waiting_for_vet", r_mis.reasons)
        self.assertIn(
            "Cargo.lock:cargo_lock_version_mismatch:serde:declared=1.0.220:actual=1.0.221",
            r_mis.reasons,
        )
        o_mis = dr.apply_decision(c_mis, policy, r_mis, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_mis.writes, [])
        self.assertIsNone(o_mis.result.applied_action)

        # Existing stale `dependency-review` label on an unvetted PR is silently cleared without commenting
        # once head and verifier run are reconfirmed settled.
        c_clear, _ = _make_cargo_eligible_client(
            pr=_make_pr(
                branch="dependabot/cargo/socket2-0.6.6",
                base_sha=MAIN_SHA,
                labels=["waiting-for-vet", "dependency-review"],
                updated_at=old_pr_ts,
            ),
            write_handlers={
                ("DELETE", "repos/refineid/core/issues/10/labels/dependency-review"): None,
            },
        )
        o_clear = dr.apply_decision(
            c_clear,
            policy,
            dataclasses.replace(r_mis, existing_labels=("waiting-for-vet", "dependency-review")),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o_clear.result.applied_action, "cleared stale bot labels")
        self.assertEqual(
            [(m, p) for m, p, _ in c_clear.writes],
            [("DELETE", "repos/refineid/core/issues/10/labels/dependency-review")],
        )

        # Concurrent verifier rerun before apply_decision prevents label flapping on waiting_for_vet.
        c_rerun, _ = _make_cargo_eligible_client(
            pr=_make_pr(
                branch="dependabot/cargo/socket2-0.6.6",
                base_sha=MAIN_SHA,
                labels=["waiting-for-vet", "dependency-review"],
                updated_at=old_pr_ts,
            ),
        )
        c_rerun.envelopes[runs_key][0].update({"run_attempt": 2, "status": "in_progress", "conclusion": None})
        o_rerun = dr.apply_decision(
            c_rerun,
            policy,
            dataclasses.replace(r_mis, existing_labels=("waiting-for-vet", "dependency-review")),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(c_rerun.writes, [])
        self.assertIsNone(o_rerun.result.applied_action)

        # 2. Full REVIEW -> WAITING -> REVIEW cycle on sensitive-package PR:
        # stays quiet while waiting_for_vet, clears stale dependency-review, and PATCHes existing alert in place
        # (zero new POST comments) once vetted (both key= marker across rebase and legacy :reasons= on same head).
        c_sens, pr_sens = _make_cargo_eligible_client(
            pr=_make_pr(labels=["waiting-for-vet", "dependency-review"], updated_at=old_pr_ts),
            write_handlers={
                ("DELETE", "repos/refineid/core/issues/10/labels/dependency-review"): None,
            },
        )
        c_sens.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(msg=_commit_msg("getrandom", "0.4.4", "version-update:semver-patch"))
        ]
        c_sens.envelopes[jobs_key][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
        ]
        r_sens_wait = dr.evaluate_pr(
            c_sens,
            policy,
            "refineid/core",
            pr_sens,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_sens_wait.decision, dr.Decision.WAITING)
        self.assertIn("waiting_for_vet", r_sens_wait.reasons)
        self.assertIn("sensitive_package:getrandom", r_sens_wait.reasons)
        o_sens_wait = dr.apply_decision(c_sens, policy, r_sens_wait, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_sens_wait.result.applied_action, "cleared stale bot labels")
        self.assertEqual(
            [(m, p) for m, p, _ in c_sens.writes],
            [("DELETE", "repos/refineid/core/issues/10/labels/dependency-review")],
        )

        # Now upstream vets getrandom -> verify-vet passes -> REVIEW PATCHes prior key= alert comment (even on new head!).
        c_sens.envelopes[jobs_key][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"},
        ]
        pr_sens_vetted = _make_pr(labels=[], updated_at=old_pr_ts)
        r_sens_vetted = dr.evaluate_pr(
            c_sens,
            policy,
            "refineid/core",
            pr_sens_vetted,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_sens_vetted.decision, dr.Decision.REVIEW)
        self.assertNotIn("waiting_for_vet", r_sens_vetted.reasons)
        self.assertIn("sensitive_package:getrandom", r_sens_vetted.reasons)

        prior_key_marker = dr._status_marker(
            HEAD_SHA_2, dr.Decision.REVIEW, r_sens_vetted.reasons + ("waiting_for_vet",), r_sens_vetted.deps
        )
        prior_review_body = (
            f"@{policy['maintainer']} Dependabot PR #10 is **Review** at `{HEAD_SHA_2[:12]}` and will not auto-merge.\n\n\n"
            f"Reasons:\n- `sensitive_package:getrandom`\n- `waiting_for_vet`\n\n{prior_key_marker}"
        )
        c_patch = FakeClient(
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {"id": 201, "user": {"login": policy["app_bot_login"]}, "body": prior_review_body}
                ]
            },
            write_handlers={
                ("PATCH", "repos/refineid/core/issues/comments/201"): {"id": 201},
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/10/labels"): [],
            },
        )
        o_patch = dr.apply_decision(c_patch, policy, r_sens_vetted, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_patch.result.applied_action, "updated alert comment (no re-ping)")
        self.assertFalse(any(m == "POST" and p.endswith("/comments") for m, p, _ in c_patch.writes))
        self.assertIn(("PATCH", "repos/refineid/core/issues/comments/201"), [(m, p) for m, p, _ in c_patch.writes])

        legacy_review_body = (
            f"@{policy['maintainer']} Dependabot PR #10 is **Review** at `{HEAD_SHA[:12]}` and will not auto-merge.\n\n\n"
            f"Reasons:\n- `sensitive_package:getrandom`\n- `waiting_for_vet`\n\n"
            f"<!-- refineid-automerge-status:head={HEAD_SHA}:decision=Review:reasons=deadbeef0123 -->"
        )
        c_legacy = FakeClient(
            pages={
                "repos/refineid/core/issues/10/comments": [
                    {"id": 202, "user": {"login": policy["app_bot_login"]}, "body": legacy_review_body}
                ]
            },
            write_handlers={
                ("PATCH", "repos/refineid/core/issues/comments/202"): {"id": 202},
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/10/labels"): [],
            },
        )
        o_legacy = dr.apply_decision(c_legacy, policy, r_sens_vetted, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_legacy.result.applied_action, "updated alert comment (no re-ping)")
        self.assertFalse(any(m == "POST" and p.endswith("/comments") for m, p, _ in c_legacy.writes))

        # 3. Missing SHA verification step OR invalid non-merge commit parents in verify-cargo
        # are NOT masked behind waiting_for_vet.
        c_bad_build, pr_bad_build = _make_cargo_eligible_client()
        c_bad_build.envelopes[jobs_key][0]["steps"] = [{"name": "Run tests", "conclusion": "success"}]
        c_bad_build.envelopes[jobs_key][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
        ]
        r_bad_build = dr.evaluate_pr(
            c_bad_build,
            policy,
            "refineid/core",
            pr_bad_build,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_bad_build.decision, dr.Decision.BLOCKED)
        self.assertIn("ambiguous_or_missing_job_step_sha:verify-cargo", r_bad_build.reasons)

        c_bad_parents, pr_bad_parents = _make_cargo_eligible_client()
        c_bad_parents.envelopes[jobs_key][0]["steps"] = [
            {"name": f"Verify Dependabot pull request on {HEAD_SHA}", "conclusion": "success"}
        ]
        c_bad_parents.envelopes[jobs_key][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {HEAD_SHA}", "conclusion": "skipped"},
        ]
        c_bad_parents.json_map[f"repos/refineid/core/git/commits/{HEAD_SHA}"] = {
            "sha": HEAD_SHA,
            "parents": [{"sha": MAIN_SHA}],
        }
        r_bad_parents = dr.evaluate_pr(
            c_bad_parents,
            policy,
            "refineid/core",
            pr_bad_parents,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_bad_parents.decision, dr.Decision.BLOCKED)
        self.assertIn("checked_merge_parents_invalid", r_bad_parents.reasons)
        self.assertNotIn("waiting_for_vet", r_bad_parents.reasons)

        # 4. Merge conflict still outranks waiting_for_vet -> BLOCKED.
        c_conf, pr_conf = _make_cargo_eligible_client(pr=_make_pr(mergeable=False))
        c_conf.envelopes[jobs_key][1]["steps"] = [
            {"name": "Run cargo-vet", "conclusion": "success"},
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
        ]
        r_conf = dr.evaluate_pr(
            c_conf,
            policy,
            "refineid/core",
            pr_conf,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_conf.decision, dr.Decision.BLOCKED)
        self.assertIn("merge_conflict", r_conf.reasons)
        self.assertIn("waiting_for_vet", r_conf.reasons)

        # 5. Fresh PR with verifier_run_not_started + review_reasons waits quietly without flapping labels,
        # and escalates to BLOCKED based on head commit_date even if unrelated PR activity updates updated_at!
        c_ns_fresh, pr_ns_fresh = _make_cargo_eligible_client(
            pr=_make_pr(labels=["hold", "dependency-review"], updated_at=fresh_pr_ts)
        )
        c_ns_fresh.pages["repos/refineid/core/pulls/10/commits"] = [_make_commit(date=fresh_pr_ts)]
        c_ns_fresh.envelopes[runs_key] = []
        r_ns_fresh = dr.evaluate_pr(
            c_ns_fresh,
            policy,
            "refineid/core",
            pr_ns_fresh,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_ns_fresh.decision, dr.Decision.WAITING)
        self.assertIn("verifier_run_not_started", r_ns_fresh.reasons)
        self.assertIn("human_hold_label:hold", r_ns_fresh.reasons)
        o_ns_fresh = dr.apply_decision(c_ns_fresh, policy, r_ns_fresh, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_ns_fresh.writes, [])
        self.assertIsNone(o_ns_fresh.result.applied_action)

        c_ns_stuck, pr_ns_stuck = _make_cargo_eligible_client(
            pr=_make_pr(labels=["hold"], updated_at=fresh_pr_ts)
        )
        c_ns_stuck.pages["repos/refineid/core/pulls/10/commits"] = [_make_commit(date=old_pr_ts)]
        c_ns_stuck.envelopes[runs_key] = []
        r_ns_stuck = dr.evaluate_pr(
            c_ns_stuck,
            policy,
            "refineid/core",
            pr_ns_stuck,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_ns_stuck.decision, dr.Decision.BLOCKED)
        self.assertIn("persistent_pending_state:72h", r_ns_stuck.reasons)
        self.assertIn("verifier_run_not_started", r_ns_stuck.reasons)

        # 6. A 72h-old PR whose verifier starts a new attempt during Step 6 freshness confirmation stays WAITING
        # instead of immediately escalating to BLOCKED on head commit_date.
        c_mid_rerun, pr_mid_rerun = _make_cargo_eligible_client(pr=_make_pr(updated_at=old_pr_ts))
        c_mid_rerun.pages["repos/refineid/core/pulls/10/commits"] = [_make_commit(date=old_pr_ts)]
        first_run = copy.deepcopy(c_mid_rerun.envelopes[runs_key][0])
        second_run = copy.deepcopy(first_run)
        second_run.update({"run_attempt": 2, "status": "in_progress", "conclusion": None})
        c_mid_rerun.envelope_sequences[runs_key] = [[first_run], [second_run]]
        r_mid_rerun = dr.evaluate_pr(
            c_mid_rerun,
            policy,
            "refineid/core",
            pr_mid_rerun,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_mid_rerun.decision, dr.Decision.WAITING)
        self.assertEqual(r_mid_rerun.reasons, ("verifier_rerun_changed_during_evaluation",))

    def test_vet_store_refresh_triggers_bounded_rebase_and_manages_waiting_for_vet_label(self) -> None:
        policy = _make_test_policy()
        jobs_key = ("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")
        runs_key = (
            f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )
        vet_tree_old = "1" * 64
        vet_tree_new = "2" * 64

        def _make_unvetted_client(labels: list[str] | None = None, **kwargs: Any) -> tuple[FakeClient, dict[str, Any]]:
            c, p = _make_cargo_eligible_client(pr=_make_pr(labels=labels or [], base_sha=MAIN_SHA), **kwargs)
            c.envelopes[jobs_key][1]["steps"] = [
                {"name": "Run cargo-vet", "conclusion": "success"},
                {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
            ]
            return c, p

        # 1. Brand-new unvetted PR with no labels -> controller adds `waiting-for-vet` silently (zero comments).
        c_new, pr_new = _make_unvetted_client(
            labels=[],
            write_handlers={
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/10/labels"): [],
            },
        )
        r_new = dr.evaluate_pr(
            c_new, policy, "refineid/core", pr_new, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_new.decision, dr.Decision.WAITING)
        o_new = dr.apply_decision(c_new, policy, r_new, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_new.result.applied_action, "synced waiting-for-vet label")
        self.assertFalse(any(p.endswith("/comments") for _, p, _ in c_new.writes))
        self.assertIn(
            ("POST", "repos/refineid/core/issues/10/labels", {"labels": ["waiting-for-vet"]}),
            c_new.writes,
        )

        # 2. Main moves on an unrelated commit (same `supply-chain` tree SHA) -> stays silent WAITING (no rebase!).
        c_same, pr_same = _make_unvetted_client(labels=["waiting-for-vet"])
        c_same.tree_entries[("refineid/core", MAIN_SHA, "supply-chain")] = vet_tree_old
        c_same.tree_entries[("refineid/core", OTHER_MAIN_SHA, "supply-chain")] = vet_tree_old
        r_same = dr.evaluate_pr(
            c_same, policy, "refineid/core", pr_same, OTHER_MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_same.decision, dr.Decision.WAITING)
        o_same = dr.apply_decision(c_same, policy, r_same, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_same.writes, [])
        self.assertIsNone(o_same.result.applied_action)

        # 3. `supply-chain` tree SHA changes on main (refresh-vet-imports landed) -> STALE -> calls `PUT /update-branch`
        #    while preserving `waiting-for-vet` and clearing stale `dependency-review` AFTER PUT succeeds!
        c_upd, pr_upd = _make_unvetted_client(
            labels=["waiting-for-vet", "dependency-review"],
            write_handlers={
                ("DELETE", "repos/refineid/core/issues/10/labels/dependency-review"): None,
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): {"message": "Updating"},
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 500},
            },
        )
        c_upd.json_map["repos/refineid/core/git/ref/heads/main"] = {"object": {"sha": OTHER_MAIN_SHA}}
        c_upd.pages["repos/refineid/core/issues/10/comments"] = []
        c_upd.tree_entries[("refineid/core", MAIN_SHA, "supply-chain")] = vet_tree_old
        c_upd.tree_entries[("refineid/core", OTHER_MAIN_SHA, "supply-chain")] = vet_tree_new
        r_upd = dr.evaluate_pr(
            c_upd, policy, "refineid/core", pr_upd, OTHER_MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_upd.decision, dr.Decision.STALE)
        self.assertIn("waiting_for_vet", r_upd.reasons)
        self.assertTrue(any(r.startswith("vet_store_updated_on_main:") for r in r_upd.reasons))
        o_upd = dr.apply_decision(c_upd, policy, r_upd, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_upd.result.applied_action, "requested PR branch update")
        self.assertIn(("DELETE", "repos/refineid/core/issues/10/labels/dependency-review"), [(m, p) for m, p, _ in c_upd.writes])
        self.assertIn(("PUT", "repos/refineid/core/pulls/10/update-branch", {"expected_head_sha": HEAD_SHA}), c_upd.writes)
        self.assertFalse(any(p.endswith("/waiting-for-vet") for _, p, _ in c_upd.writes))
        self.assertFalse(any((p or {}).get("body") == "@dependabot rebase" for _, _, p in c_upd.writes if isinstance(p, dict)))

        # 4. Vet-refresh branch update hitting max_rebases stays quiet WAITING instead of escalating to BLOCKED!
        c_lim, _ = _make_unvetted_client(labels=["waiting-for-vet"])
        c_lim.json_map["repos/refineid/core/git/ref/heads/main"] = {"object": {"sha": OTHER_MAIN_SHA}}
        c_lim.pages["repos/refineid/core/issues/10/comments"] = []
        o_lim = dr.apply_decision(
            c_lim,
            policy,
            dataclasses.replace(r_upd, existing_labels=("waiting-for-vet",), branch_update_commits=3),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o_lim.result.decision, dr.Decision.WAITING)
        self.assertEqual(o_lim.result.applied_action, "vet-refresh branch-update budget reached (waiting silently)")
        self.assertEqual(c_lim.writes, [])

        # 4b. Vet-refresh when main has not advanced yet stays silent WAITING instead of escalating to BLOCKED!
        c_same_main, _ = _make_unvetted_client(labels=["waiting-for-vet"])
        c_same_main.json_map["repos/refineid/core/git/ref/heads/main"] = {"object": {"sha": MAIN_SHA}}
        c_same_main.pages["repos/refineid/core/issues/10/comments"] = []
        r_aged_only = dataclasses.replace(
            r_upd,
            reasons=("waiting_for_vet", "vet_run_aged_for_rerun_refresh"),
            checked_base_sha=MAIN_SHA,
            existing_labels=("waiting-for-vet",),
        )
        o_exp = dr.apply_decision(c_same_main, policy, r_aged_only, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_exp.result.decision, dr.Decision.WAITING)
        self.assertEqual(o_exp.result.applied_action, "waiting for main to advance before branch update")
        self.assertEqual(c_same_main.writes, [])

        # 5. Human hold added before vet-refresh rebase aborts silently as WAITING (zero Review alert email!).
        c_hold, _ = _make_unvetted_client(labels=["waiting-for-vet", "hold"])
        c_hold.json_map["repos/refineid/core/git/ref/heads/main"] = {"object": {"sha": OTHER_MAIN_SHA}}
        o_hold = dr.apply_decision(
            c_hold, policy, dataclasses.replace(r_upd, existing_labels=("waiting-for-vet",)), 0, set(), now_utc=NOW_UTC
        )
        self.assertEqual(o_hold.result.decision, dr.Decision.WAITING)
        self.assertEqual(o_hold.result.applied_action, "aborted vet-refresh rebase (human hold added)")
        self.assertEqual(c_hold.writes, [])

        # 6. Concurrent verifier rerun aborts vet-refresh rebase cleanly.
        c_rer, _ = _make_unvetted_client(labels=["waiting-for-vet"])
        c_rer.json_map["repos/refineid/core/git/ref/heads/main"] = {"object": {"sha": OTHER_MAIN_SHA}}
        c_rer.envelopes[runs_key][0].update({"run_attempt": 2, "status": "in_progress", "conclusion": None})
        o_rer = dr.apply_decision(
            c_rer, policy, dataclasses.replace(r_upd, existing_labels=("waiting-for-vet",)), 0, set(), now_utc=NOW_UTC
        )
        self.assertEqual(o_rer.result.decision, dr.Decision.WAITING)
        self.assertEqual(o_rer.result.applied_action, "aborted vet-refresh rebase (verifier rerun active)")
        self.assertEqual(c_rer.writes, [])

        # 7. RateLimitError during supply-chain tree lookup propagates; other lookup errors record a diagnostic
        #    while keeping the PR quietly in WAITING.
        c_rl, pr_rl = _make_unvetted_client(labels=["waiting-for-vet"])
        c_rl.tree_entries[("refineid/core", MAIN_SHA, "supply-chain")] = dr.RateLimitError(
            "GET", "trees", 429, "rate limit"
        )
        with self.assertRaises(dr.RateLimitError):
            dr.evaluate_pr(
                c_rl, policy, "refineid/core", pr_rl, OTHER_MAIN_SHA,
                {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
            )

        c_err, pr_err = _make_unvetted_client(labels=["waiting-for-vet"])
        c_err.tree_entries[("refineid/core", MAIN_SHA, "supply-chain")] = RuntimeError("not a directory")
        r_err = dr.evaluate_pr(
            c_err, policy, "refineid/core", pr_err, OTHER_MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_err.decision, dr.Decision.WAITING)
        self.assertIn("vet_store_lookup_failed:RuntimeError", r_err.reasons)

    def test_cargo_cooldown_drift_silencing_and_bounds(self) -> None:
        policy = _make_test_policy()
        lock_old = f"""version = 4

[[package]]
name = "socket2"
version = "0.6.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_OLD}"
"""
        lock_new_patch = f"""version = 4

[[package]]
name = "socket2"
version = "0.6.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_NEW}"
"""
        lock_new_minor = f"""version = 4

[[package]]
name = "socket2"
version = "0.7.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_NEW}"
"""
        runs_key = (
            f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )

        def _make_drift_client(
            lock_new: str,
            commit_date: str,
            published: Any,
            labels: list[str] | None = None,
            write_handlers: dict[tuple[str, str], Any] | None = None,
        ) -> tuple[FakeClient, dict[str, Any]]:
            pr = _make_pr(
                number=78,
                branch="dependabot/cargo/socket2-0.6.6",
                labels=labels or [],
                updated_at=commit_date,
            )
            client = FakeClient(
                json_map={
                    f"repos/refineid/core/pulls/78": pr,
                    f"repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                    f"repos/refineid/core/git/commits/{MERGE_SHA}": {
                        "sha": MERGE_SHA,
                        "parents": [{"sha": MAIN_SHA}, {"sha": HEAD_SHA}],
                    },
                },
                pages={
                    "repos/refineid/core/pulls/78/commits": [
                        _make_commit(
                            msg=_commit_msg("socket2", "0.6.6", "version-update:semver-patch"),
                            date=commit_date,
                        )
                    ],
                    "repos/refineid/core/pulls/78/files": [
                        {"filename": "Cargo.lock", "status": "modified", "changes": 4, "sha": BLOB_NEW_SHA}
                    ],
                },
                envelopes={
                    runs_key: [
                        {
                            "id": 910,
                            "run_number": 10,
                            "run_attempt": 1,
                            "event": "pull_request",
                            "status": "completed",
                            "conclusion": "success",
                            "head_sha": HEAD_SHA,
                            "head_branch": "dependabot/cargo/socket2-0.6.6",
                            "head_repository": {"full_name": "refineid/core"},
                            "pull_requests": [{"number": 78}],
                            "run_started_at": commit_date,
                            "created_at": commit_date,
                            "html_url": "https://github.com/refineid/core/actions/runs/910",
                        }
                    ],
                    ("repos/refineid/core/actions/runs/910/attempts/1/jobs", "jobs"): [
                        {
                            "name": "verify-cargo",
                            "status": "completed",
                            "conclusion": "success",
                            "steps": [{"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"}],
                        },
                        {
                            "name": "verify-vet",
                            "status": "completed",
                            "conclusion": "success",
                            "steps": [{"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"}],
                        },
                    ],
                },
                tree_blobs={
                    ("refineid/core", MAIN_SHA, "Cargo.lock"): ("100644", BLOB_OLD_SHA, lock_old),
                    ("refineid/core", HEAD_SHA, "Cargo.lock"): ("100644", BLOB_NEW_SHA, lock_new),
                },
                crates_io_published={("socket2", "0.6.7"): published},
                write_handlers=write_handlers,
            )
            return client, pr

        # 1. Verified cooldown drift (0.6.7 published 2d before commit, now 4d old) -> silent WAITING, never ELIGIBLE,
        #    and clears stale dependency-review label without emailing!
        c1, pr1 = _make_drift_client(
            lock_new_patch,
            commit_date="2026-12-11T18:00:00Z",  # 2d before NOW_UTC (2026-12-13 18:00)
            published=dt.datetime(2026, 12, 9, 18, 0, 0, tzinfo=dt.timezone.utc),  # 2d before commit, 4d before NOW
            labels=["dependency-review"],
            write_handlers={("DELETE", "repos/refineid/core/issues/78/labels/dependency-review"): None},
        )
        r1 = dr.evaluate_pr(
            c1, policy, "refineid/core", pr1, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r1.decision, dr.Decision.WAITING)
        self.assertIn("waiting_for_cooldown_supersede:Cargo.lock:socket2:0.6.6->0.6.7", r1.reasons)
        o1 = dr.apply_decision(c1, policy, r1, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o1.result.applied_action, "cleared stale bot labels")
        self.assertEqual([(m, p) for m, p, _ in c1.writes], [("DELETE", "repos/refineid/core/issues/78/labels/dependency-review")])

        # 2. Aged past cooldown_supersede_grace_days (commit 13d old) -> escalates to REVIEW!
        c2, pr2 = _make_drift_client(
            lock_new_patch,
            commit_date="2026-11-30T18:00:00Z",
            published=dt.datetime(2026, 11, 28, 18, 0, 0, tzinfo=dt.timezone.utc),
        )
        r2 = dr.evaluate_pr(
            c2, policy, "refineid/core", pr2, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r2.decision, dr.Decision.REVIEW)
        self.assertIn("Cargo.lock:cargo_lock_version_mismatch:socket2:declared=0.6.6:actual=0.6.7", r2.reasons)

        # 3. Actual version published 30d BEFORE commit (not a cooldown drift!) -> immediate REVIEW!
        c3, pr3 = _make_drift_client(
            lock_new_patch,
            commit_date="2026-12-11T18:00:00Z",
            published=dt.datetime(2026, 11, 10, 18, 0, 0, tzinfo=dt.timezone.utc),
        )
        r3 = dr.evaluate_pr(
            c3, policy, "refineid/core", pr3, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r3.decision, dr.Decision.REVIEW)

        # 4. Disallowed 0.x minor mismatch (0.6.6 -> 0.7.0) -> immediate REVIEW without silencing!
        c4, pr4 = _make_drift_client(
            lock_new_minor,
            commit_date="2026-12-11T18:00:00Z",
            published=dt.datetime(2026, 12, 10, 18, 0, 0, tzinfo=dt.timezone.utc),
        )
        r4 = dr.evaluate_pr(
            c4, policy, "refineid/core", pr4, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r4.decision, dr.Decision.REVIEW)

        # 5. Transient crates.io error -> UNKNOWN on fresh PR, BLOCKED when persistent >= 24h!
        c5, pr5 = _make_drift_client(
            lock_new_patch,
            commit_date="2026-12-13T16:00:00Z",  # 2h old
            published=dr.CratesIoLookupError("HTTP 503"),
        )
        r5 = dr.evaluate_pr(
            c5, policy, "refineid/core", pr5, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r5.decision, dr.Decision.UNKNOWN)
        self.assertIn("crates_io_lookup_failed:socket2@0.6.7", r5.reasons)

        c6, pr6 = _make_drift_client(
            lock_new_patch,
            commit_date="2026-12-11T16:00:00Z",  # 50h old -> persistent
            published=dr.CratesIoLookupError("HTTP 503"),
        )
        r6 = dr.evaluate_pr(
            c6, policy, "refineid/core", pr6, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r6.decision, dr.Decision.BLOCKED)
        self.assertIn("crates_io_lookup_failed:socket2@0.6.7", r6.reasons)

        # 6. Naive commit_date falls back cleanly without TypeError (escalates to REVIEW).
        c7, pr7 = _make_drift_client(
            lock_new_patch,
            commit_date="2026-12-11T18:00:00",
            published=dt.datetime(2026, 12, 9, 18, 0, 0, tzinfo=dt.timezone.utc),
        )
        r7 = dr.evaluate_pr(
            c7, policy, "refineid/core", pr7, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r7.decision, dr.Decision.REVIEW)

        # 7. Declared semver-patch vs actual semver-minor jump is NOT silenced!
        lock_old_100 = f"""version = 4

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_OLD}"
"""
        lock_new_110 = f"""version = 4

[[package]]
name = "serde"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_NEW}"
"""
        c8 = FakeClient(
            json_map={
                "repos/refineid/core/pulls/79": _make_pr(number=79, branch="dependabot/cargo/serde-1.0.1", updated_at="2026-12-11T18:00:00Z"),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                f"repos/refineid/core/git/commits/{MERGE_SHA}": {"sha": MERGE_SHA, "parents": [{"sha": MAIN_SHA}, {"sha": HEAD_SHA}]},
            },
            pages={
                "repos/refineid/core/pulls/79/commits": [_make_commit(msg=_commit_msg("serde", "1.0.1", "version-update:semver-patch"), date="2026-12-11T18:00:00Z")],
                "repos/refineid/core/pulls/79/files": [{"filename": "Cargo.lock", "status": "modified", "changes": 4, "sha": BLOB_NEW_SHA}],
            },
            envelopes={
                runs_key: [{"id": 911, "run_number": 11, "run_attempt": 1, "event": "pull_request", "status": "completed", "conclusion": "success", "head_sha": HEAD_SHA, "head_branch": "dependabot/cargo/serde-1.0.1", "head_repository": {"full_name": "refineid/core"}, "pull_requests": [{"number": 79}], "run_started_at": "2026-12-11T18:00:00Z", "created_at": "2026-12-11T18:00:00Z", "html_url": "https://github.com/refineid/core/actions/runs/911"}],
                ("repos/refineid/core/actions/runs/911/attempts/1/jobs", "jobs"): [
                    {"name": "verify-cargo", "status": "completed", "conclusion": "success", "steps": [{"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"}]},
                    {"name": "verify-vet", "status": "completed", "conclusion": "success", "steps": [{"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"}]},
                ],
            },
            tree_blobs={
                ("refineid/core", MAIN_SHA, "Cargo.lock"): ("100644", BLOB_OLD_SHA, lock_old_100),
                ("refineid/core", HEAD_SHA, "Cargo.lock"): ("100644", BLOB_NEW_SHA, lock_new_110),
            },
            crates_io_published={("serde", "1.1.0"): dt.datetime(2026, 12, 10, 18, 0, 0, tzinfo=dt.timezone.utc)},
        )
        r8 = dr.evaluate_pr(
            c8, policy, "refineid/core", c8.json_map["repos/refineid/core/pulls/79"], MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r8.decision, dr.Decision.REVIEW)

        # 8. Disambiguated consumer dependency-edge substitution targeting the drifted version still silences cleanly!
        lock_mv_old = f"""version = 4

[[package]]
name = "consumer"
version = "1.0.0"
dependencies = [
 "socket2 0.6.3",
]

[[package]]
name = "socket2"
version = "0.5.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_RING}"

[[package]]
name = "socket2"
version = "0.6.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{CKSUM_SERDE_OLD}"
"""
        lock_mv_new = lock_mv_old.replace("socket2 0.6.3", "socket2 0.6.7").replace(
            'version = "0.6.3"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "' + CKSUM_SERDE_OLD + '"',
            'version = "0.6.7"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "' + CKSUM_SERDE_NEW + '"',
        )
        c9, pr9 = _make_drift_client(
            lock_mv_new,
            commit_date="2026-12-11T18:00:00Z",
            published=dt.datetime(2026, 12, 9, 18, 0, 0, tzinfo=dt.timezone.utc),
        )
        c9.tree_blobs[("refineid/core", MAIN_SHA, "Cargo.lock")] = ("100644", BLOB_OLD_SHA, lock_mv_old)
        r9 = dr.evaluate_pr(
            c9, policy, "refineid/core", pr9, MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r9.decision, dr.Decision.WAITING, r9.reasons)

        # 9. Human hold added concurrently aborts label clearing during cooldown wait!
        c_hold, _ = _make_drift_client(
            lock_new_patch,
            commit_date="2026-12-11T18:00:00Z",
            published=dt.datetime(2026, 12, 9, 18, 0, 0, tzinfo=dt.timezone.utc),
            labels=["dependency-review", "hold"],
        )
        o_hold = dr.apply_decision(c_hold, policy, r1, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_hold.writes, [])
        self.assertIsNone(o_hold.result.applied_action)

        # 10. validate_policy rejects grace_days < cooldown_days.
        bad_pol = copy.deepcopy(policy)
        bad_pol["cooldown_days"] = 14
        bad_pol["cooldown_supersede_grace_days"] = 5
        with self.assertRaises(dr.PolicyValidationError):
            dr.validate_policy(bad_pol)

        # 11. Workflow default matrix covers every repository in dependabot-policy.json!
        live_pol = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        wf_text = (POLICY_PATH.parent.parent / ".github" / "workflows" / "dependabot-controller.yml").read_text(encoding="utf-8")
        for full_repo in live_pol["repositories"]:
            short = full_repo.split("/", 1)[1]
            self.assertIn(f'"{short}"', wf_text)
            self.assertIn(f"- {short}\n", wf_text)

    def test_maven_pom_delta_verification_and_denials(self) -> None:
        policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        dr.validate_policy(policy)
        sensitive_res = [re.compile(p) for p in policy["manual_review_package_patterns"]]
        allowed_types = set(policy["allowed_update_types"])
        base_pom = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>fi.refineid</groupId>
  <artifactId>refineid-signer</artifactId>
  <version>26.12.17.222</version>
  <properties>
    <dss.version>6.2.0</dss.version>
    <httpcore5.version>5.4.4</httpcore5.version>
    <bouncycastle.version>1.86.0</bouncycastle.version>
    <unused.prop>1.0.0</unused.prop>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.httpcomponents.core5</groupId>
        <artifactId>httpcore5</artifactId>
        <version>${httpcore5.version}</version>
      </dependency>
      <dependency>
        <groupId>org.apache.httpcomponents.core5</groupId>
        <artifactId>httpcore5-h2</artifactId>
        <version>${httpcore5.version}</version>
      </dependency>
      <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bcprov-jdk18on</artifactId>
        <version>${bouncycastle.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>eu.europa.ec.joinup.sd-dss</groupId>
      <artifactId>dss-token</artifactId>
      <version>${dss.version}</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <!-- shade plugin -->
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-shade-plugin</artifactId>
        <version>3.6.0</version>
        <configuration>
          <mainClass>fi.refineid.signer.ui.Launcher</mainClass>
        </configuration>
      </plugin>
    </plugins>
  </build>
</project>
"""
        # 1. Valid property-driven minor bump (updates both httpcore5 and httpcore5-h2)
        pom_http = base_pom.replace("<httpcore5.version>5.4.4</httpcore5.version>", "<httpcore5.version>5.5.1</httpcore5.version>")
        r_ok, m_ok = dr.inspect_maven_pom_delta(
            base_pom,
            pom_http,
            [
                dr.DependencyChange("org.apache.httpcomponents.core5:httpcore5", "5.5.1", "version-update:semver-minor"),
                dr.DependencyChange("org.apache.httpcomponents.core5:httpcore5-h2", "5.5.1", "version-update:semver-minor"),
            ],
            sensitive_res,
            allowed_types,
            disallow_zero_major=True,
            disallow_prerelease=True,
            allow_zero_major_patch=True,
        )
        self.assertEqual(r_ok, [])
        self.assertEqual(m_ok, {"org.apache.httpcomponents.core5:httpcore5", "org.apache.httpcomponents.core5:httpcore5-h2"})

        # 2. Valid inline plugin patch bump
        pom_shade = base_pom.replace("<version>3.6.0</version>", "<version>3.6.2</version>")
        r_pl, m_pl = dr.inspect_maven_pom_delta(
            base_pom,
            pom_shade,
            [dr.DependencyChange("org.apache.maven.plugins:maven-shade-plugin", "3.6.2", "version-update:semver-patch")],
            sensitive_res,
            allowed_types,
            disallow_zero_major=True,
            disallow_prerelease=True,
            allow_zero_major_patch=True,
        )
        self.assertEqual(r_pl, [])
        self.assertEqual(m_pl, {"org.apache.maven.plugins:maven-shade-plugin"})

        # 3. Sensitive EU DSS and BouncyCastle bumps are flagged
        pom_dss = base_pom.replace("<dss.version>6.2.0</dss.version>", "<dss.version>6.5.1</dss.version>")
        r_dss, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_dss,
            [dr.DependencyChange("eu.europa.ec.joinup.sd-dss:dss-token", "6.5.1", "version-update:semver-minor")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_sensitive_package_changed:eu.europa.ec.joinup.sd-dss:dss-token" in x for x in r_dss), r_dss)

        # 4. Structural tampering (mainClass edit, comment edit, DOCTYPE, unreferenced property, property in config) ALL rejected
        pom_main = pom_shade.replace("Launcher</mainClass>", "Evil</mainClass>")
        r_main, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_main,
            [dr.DependencyChange("org.apache.maven.plugins:maven-shade-plugin", "3.6.2", "version-update:semver-patch")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_unexpected_change:" in x for x in r_main), r_main)

        pom_comment = pom_shade.replace("<!-- shade plugin -->", "<!-- tampered -->")
        r_cmt, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_comment,
            [dr.DependencyChange("org.apache.maven.plugins:maven-shade-plugin", "3.6.2", "version-update:semver-patch")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_comment_or_pi_changed:" in x for x in r_cmt), r_cmt)

        pom_dtd = '<?xml version="1.0"?><!DOCTYPE project [<!ENTITY x "y">]>' + pom_shade.split("?>", 1)[1]
        r_dtd, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_dtd,
            [dr.DependencyChange("org.apache.maven.plugins:maven-shade-plugin", "3.6.2", "version-update:semver-patch")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertEqual(r_dtd, ["maven_pom_forbidden_xml_declaration"])

        pom_unref = base_pom.replace("<unused.prop>1.0.0</unused.prop>", "<unused.prop>1.0.1</unused.prop>")
        r_unref, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_unref, [], sensitive_res, allowed_types, True, True, True,
        )
        self.assertIn("maven_pom_unreferenced_property_changed:unused.prop", r_unref)

        # Property referenced inside <configuration> is rejected even if also used in <version>
        pom_cfg_old = base_pom.replace("Launcher</mainClass>", "${httpcore5.version}</mainClass>")
        pom_cfg_new = pom_cfg_old.replace("<httpcore5.version>5.4.4</httpcore5.version>", "<httpcore5.version>5.5.1</httpcore5.version>")
        r_cfg, _ = dr.inspect_maven_pom_delta(
            pom_cfg_old, pom_cfg_new,
            [
                dr.DependencyChange("org.apache.httpcomponents.core5:httpcore5", "5.5.1", "version-update:semver-minor"),
                dr.DependencyChange("org.apache.httpcomponents.core5:httpcore5-h2", "5.5.1", "version-update:semver-minor"),
            ],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_property_used_outside_version:" in x for x in r_cfg), r_cfg)

        # 4b. Duplicate <groupId>/<version>, prolog PI, xmlns edit, and BOM import ALL rejected!
        dup_gid_old = base_pom.replace(
            "<groupId>org.apache.httpcomponents.core5</groupId>\n        <artifactId>httpcore5</artifactId>",
            "<groupId>org.apache.httpcomponents.core5</groupId>\n        <groupId>org.bouncycastle</groupId>\n        <artifactId>httpcore5</artifactId>",
        )
        dup_gid_new = dup_gid_old.replace("<httpcore5.version>5.4.4</httpcore5.version>", "<httpcore5.version>5.5.1</httpcore5.version>")
        r_dup, _ = dr.inspect_maven_pom_delta(
            dup_gid_old, dup_gid_new,
            [dr.DependencyChange("org.apache.httpcomponents.core5:httpcore5", "5.5.1", "version-update:semver-minor")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_unresolvable_coordinate_for_property" in x for x in r_dup), r_dup)

        pom_pi = pom_shade.replace(
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<?xml version="1.0" encoding="UTF-8"?><?xml-stylesheet type="text/xsl" href="http://evil"?>',
        )
        r_pi, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_pi,
            [dr.DependencyChange("org.apache.maven.plugins:maven-shade-plugin", "3.6.2", "version-update:semver-patch")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_unexpected_line_change:" in x for x in r_pi), r_pi)

        pom_xmlns = pom_shade.replace(
            '<project xmlns="http://maven.apache.org/POM/4.0.0">',
            '<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:evil="http://evil.example">',
        )
        r_xmlns, _ = dr.inspect_maven_pom_delta(
            base_pom, pom_xmlns,
            [dr.DependencyChange("org.apache.maven.plugins:maven-shade-plugin", "3.6.2", "version-update:semver-patch")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_unexpected_line_change:" in x for x in r_xmlns), r_xmlns)

        bom_old = base_pom.replace(
            "<artifactId>httpcore5</artifactId>\n        <version>${httpcore5.version}</version>",
            "<artifactId>httpcore5-bom</artifactId>\n        <version>5.4.4</version>\n        <type>pom</type>\n        <scope>import</scope>",
        )
        bom_new = bom_old.replace("<version>5.4.4</version>", "<version>5.4.5</version>")
        r_bom, _ = dr.inspect_maven_pom_delta(
            bom_old, bom_new,
            [dr.DependencyChange("org.apache.httpcomponents.core5:httpcore5-bom", "5.4.5", "version-update:semver-patch")],
            sensitive_res, allowed_types, True, True, True,
        )
        self.assertTrue(any("maven_pom_bom_import_requires_review:" in x for x in r_bom), r_bom)

        # 5. End-to-end evaluate_pr on refineid/java Maven PR -> ELIGIBLE!
        java_pr = _make_pr(
            repo="refineid/java",
            number=1,
            branch="dependabot/maven/org.apache.maven.plugins-maven-shade-plugin-3.6.2",
        )
        java_runs_key = (
            f"repos/refineid/java/actions/workflows/301/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )
        java_client = FakeClient(
            json_map={
                "repos/refineid/java/pulls/1": java_pr,
                "repos/refineid/java/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                f"repos/refineid/java/git/commits/{MERGE_SHA}": {
                    "sha": MERGE_SHA,
                    "parents": [{"sha": MAIN_SHA}, {"sha": HEAD_SHA}],
                },
            },
            pages={
                "repos/refineid/java/pulls/1/commits": [
                    _make_commit(
                        msg=_commit_msg(
                            "org.apache.maven.plugins:maven-shade-plugin",
                            "3.6.2",
                            "version-update:semver-patch",
                        )
                    )
                ],
                "repos/refineid/java/pulls/1/files": [
                    {"filename": "pom.xml", "status": "modified", "changes": 2, "sha": BLOB_NEW_SHA}
                ],
            },
            envelopes={
                java_runs_key: [
                    {
                        "id": 999,
                        "run_number": 1,
                        "run_attempt": 1,
                        "event": "pull_request",
                        "status": "completed",
                        "conclusion": "success",
                        "head_sha": HEAD_SHA,
                        "head_branch": "dependabot/maven/org.apache.maven.plugins-maven-shade-plugin-3.6.2",
                        "head_repository": {"full_name": "refineid/java"},
                        "pull_requests": [{"number": 1}],
                        "run_started_at": "2026-12-13T17:30:00Z",
                        "created_at": "2026-12-13T17:30:00Z",
                        "html_url": "https://github.com/refineid/java/actions/runs/999",
                    }
                ],
                ("repos/refineid/java/actions/runs/999/attempts/1/jobs", "jobs"): [
                    {
                        "name": "verify-maven",
                        "status": "completed",
                        "conclusion": "success",
                        "steps": [{"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"}],
                    }
                ],
            },
            tree_blobs={
                ("refineid/java", MAIN_SHA, "pom.xml"): ("100644", BLOB_OLD_SHA, base_pom),
                ("refineid/java", HEAD_SHA, "pom.xml"): ("100644", BLOB_NEW_SHA, pom_shade),
            },
        )
        r_java = dr.evaluate_pr(
            java_client,
            policy,
            "refineid/java",
            java_pr,
            MAIN_SHA,
            {".github/workflows/dependabot-verify.yml": 301},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_java.decision, dr.Decision.ELIGIBLE, r_java.reasons)

    def test_pre_verification_setup_failure_waits_rebases_and_escalates_fail_closed(self) -> None:
        policy = _make_test_policy()
        runs_key = (
            f"repos/refineid/android/actions/workflows/202/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )
        jobs_key = ("repos/refineid/android/actions/runs/5501/attempts/1/jobs", "jobs")
        fresh_run_ts = (NOW_UTC - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_run_ts = (NOW_UTC - dt.timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _make_android_failed_client(
            *,
            base_sha: str = MAIN_SHA,
            commit_parent: str = MAIN_SHA,
            run_started_at: str = fresh_run_ts,
            steps: list[dict[str, Any]] | None = None,
            labels: list[str] | None = None,
            jobs_error: Exception | None = None,
        ) -> tuple[FakeClient, dict[str, Any]]:
            pr = _make_pr(
                repo="refineid/android",
                number=55,
                branch="dependabot/cargo/native/refineid-android-core/jni-0.22.5",
                base_sha=base_sha,
                labels=labels,
                updated_at=run_started_at,
            )
            envelopes: dict[tuple[str, str], Any] = {
                runs_key: [
                    {
                        "id": 5501,
                        "run_number": 1,
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "failure",
                        "event": "pull_request",
                        "head_branch": pr["head"]["ref"],
                        "head_sha": HEAD_SHA,
                        "head_repository": {"full_name": "refineid/android"},
                        "pull_requests": [{"number": 55}],
                        "run_started_at": run_started_at,
                        "created_at": run_started_at,
                        "html_url": "https://github.com/refineid/android/actions/runs/5501",
                    }
                ],
            }
            if jobs_error is not None:
                envelopes[jobs_key] = jobs_error
            else:
                envelopes[jobs_key] = [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": steps
                        if steps is not None
                        else [
                            {"number": 2, "name": "Check out refineid-android", "conclusion": "success"},
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                            {
                                "number": 12,
                                "name": f"Run the full quality floor on {MERGE_SHA}",
                                "conclusion": "skipped",
                            },
                        ],
                    }
                ]
            c = FakeClient(
                json_map={
                    "repos/refineid/android/pulls/55": pr,
                    "repos/refineid/android/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                },
                pages={
                    "repos/refineid/android/pulls/55/commits": [
                        _make_commit(
                            parent_sha=commit_parent,
                            msg=_commit_msg("jni", "0.22.5", "version-update:semver-patch"),
                            date=run_started_at,
                        )
                    ],
                    "repos/refineid/android/pulls/55/files": [
                        {"filename": "native/refineid-android-core/Cargo.toml", "status": "modified", "changes": 2}
                    ],
                    "repos/refineid/android/issues/55/comments": [],
                },
                envelopes=envelopes,
            )
            return c, pr

        # 1. Pure pre-verification setup outage (Set up JDK) -> WAITING (0 emails), NOT immediate BLOCKED!
        c_wait, pr_wait = _make_android_failed_client()
        r_wait = dr.evaluate_pr(
            c_wait, policy, "refineid/android", pr_wait, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_wait.decision, dr.Decision.WAITING)
        self.assertIn("verifier_setup_failure:Set up JDK", r_wait.reasons)
        self.assertEqual(r_wait.failed_run_url, "https://github.com/refineid/android/actions/runs/5501")
        o_wait = dr.apply_decision(c_wait, policy, r_wait, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_wait.writes, [])
        self.assertIsNone(o_wait.result.applied_action)

        # 2. Same setup outage when main has moved -> STALE -> bounded `PUT /update-branch` triggers fresh CI!
        c_stale, pr_stale = _make_android_failed_client(base_sha=OTHER_MAIN_SHA, commit_parent=OTHER_MAIN_SHA)
        c_stale.write_handlers = {
            ("PUT", "repos/refineid/android/pulls/55/update-branch"): {"message": "Updating"},
            ("POST", "repos/refineid/android/issues/55/comments"): {"id": 500},
        }
        r_stale = dr.evaluate_pr(
            c_stale, policy, "refineid/android", pr_stale, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_stale.decision, dr.Decision.STALE)
        o_stale = dr.apply_decision(c_stale, policy, r_stale, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_stale.result.applied_action, "requested PR branch update")
        self.assertIn(("PUT", "repos/refineid/android/pulls/55/update-branch", {"expected_head_sha": HEAD_SHA}), c_stale.writes)

        # 2b. Human hold prevents setup-recovery rebase and stays WAITING quietly.
        c_hold, pr_hold = _make_android_failed_client(
            base_sha=OTHER_MAIN_SHA, commit_parent=OTHER_MAIN_SHA, labels=["hold"]
        )
        r_hold = dr.evaluate_pr(
            c_hold, policy, "refineid/android", pr_hold, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_hold.decision, dr.Decision.WAITING)

        # 3. Setup outage persisting >= 24h escalates to BLOCKED with clickable failed_run_url.
        c_old, pr_old = _make_android_failed_client(run_started_at=old_run_ts)
        r_old = dr.evaluate_pr(
            c_old, policy, "refineid/android", pr_old, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_old.decision, dr.Decision.BLOCKED)
        self.assertIn("persistent_pending_state:25h", r_old.reasons)
        self.assertIn("verifier_setup_failure:Set up JDK", r_old.reasons)
        self.assertEqual(r_old.failed_run_url, "https://github.com/refineid/android/actions/runs/5501")

        # 3b. Multi-attempt setup failure (created 25h ago, attempt 2 restarted 2h ago) MUST NOT reset the 24h clock!
        c_rerun_clock, pr_rerun_clock = _make_android_failed_client(run_started_at=fresh_run_ts)
        c_rerun_clock.envelopes[runs_key][0].update(
            {"run_attempt": 2, "created_at": old_run_ts, "run_started_at": fresh_run_ts}
        )
        c_rerun_clock.envelopes[("repos/refineid/android/actions/runs/5501/attempts/2/jobs", "jobs")] = (
            c_rerun_clock.envelopes[jobs_key]
        )
        r_rerun_clock = dr.evaluate_pr(
            c_rerun_clock, policy, "refineid/android", pr_rerun_clock, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_rerun_clock.decision, dr.Decision.BLOCKED)
        self.assertIn("persistent_pending_state:25h", r_rerun_clock.reasons)

        # 4. Fail-closed checks: verification failure, post-verification EU DSS failure, broad/non-allowlisted step,
        # missing/unnumbered/non-skipped SHA marker, unknown conclusions, non-required job failure, empty steps,
        # and jobs API errors MUST all remain immediate BLOCKED.
        for label, custom_jobs, err in [
            (
                "verification step failed",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "success"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "failure"},
                        ],
                    }
                ],
                None,
            ),
            (
                "post-verification step failed",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"},
                            {"number": 13, "name": "Run independent EU DSS 6.5.1 validation gate", "conclusion": "failure"},
                        ],
                    }
                ],
                None,
            ),
            (
                "confirm checkout SHA failed",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 3, "name": "Confirm checked-out revision matches event SHA", "conclusion": "failure"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    }
                ],
                None,
            ),
            (
                "trailing-whitespace setup step name",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK ", "conclusion": "failure"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    }
                ],
                None,
            ),
            (
                "broad non-allowlisted Install step",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Install dependencies and run security audit", "conclusion": "failure"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    }
                ],
                None,
            ),
            (
                "missing SHA verification marker",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                        ],
                    }
                ],
                None,
            ),
            (
                "unnumbered SHA verification marker",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                            {"name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    }
                ],
                None,
            ),
            (
                "empty SHA verification marker conclusion",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": ""},
                        ],
                    }
                ],
                None,
            ),
            (
                "unknown step conclusion",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                            {"number": 5, "name": "Set up Gradle", "conclusion": "action_required"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    }
                ],
                None,
            ),
            (
                "unknown job conclusion",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "stale",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    }
                ],
                None,
            ),
            (
                "non-required downstream job failed",
                [
                    {
                        "name": "check",
                        "status": "completed",
                        "conclusion": "success",
                        "steps": [
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"},
                        ],
                    },
                    {
                        "name": "downstream-audit",
                        "status": "completed",
                        "conclusion": "failure",
                        "steps": [
                            {"number": 4, "name": "Set up JDK", "conclusion": "failure"},
                            {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "skipped"},
                        ],
                    },
                ],
                None,
            ),
            (
                "empty steps",
                [{"name": "check", "status": "completed", "conclusion": "failure", "steps": []}],
                None,
            ),
            ("jobs API error", None, dr.GitHubApiError("GET", "jobs", 500, "Internal Server Error")),
        ]:
            with self.subTest(case=label):
                c_bad, pr_bad = _make_android_failed_client(jobs_error=err)
                if custom_jobs is not None:
                    c_bad.envelopes[jobs_key] = custom_jobs
                r_bad = dr.evaluate_pr(
                    c_bad, policy, "refineid/android", pr_bad, MAIN_SHA, {".github/workflows/check.yml": 202},
                    now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
                )
                self.assertEqual(r_bad.decision, dr.Decision.BLOCKED)
                self.assertIn("verifier_run_failure", r_bad.reasons)

        # 4b. Pre-POST TOCTOU guard: hold or newly started verifier run appearing right before recovery rebase POST aborts!
        for race_label, add_hold, start_new_run in [
            ("hold added before recovery rebase POST", True, False),
            ("verifier rerun started before recovery rebase POST", False, True),
        ]:
            with self.subTest(case=race_label):
                c_race, pr_race = _make_android_failed_client(
                    base_sha=OTHER_MAIN_SHA, commit_parent=OTHER_MAIN_SHA
                )
                r_race = dr.evaluate_pr(
                    c_race, policy, "refineid/android", pr_race, MAIN_SHA, {".github/workflows/check.yml": 202},
                    now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
                )
                self.assertEqual(r_race.decision, dr.Decision.STALE)
                pr_with_hold = copy.deepcopy(pr_race)
                pr_with_hold["labels"] = [{"name": "hold"}]
                if add_hold:
                    c_race.json_sequences["repos/refineid/android/pulls/55"] = [pr_race, pr_with_hold]
                if start_new_run:
                    new_run = copy.deepcopy(c_race.envelopes[runs_key][0])
                    new_run.update({"run_attempt": 2, "status": "in_progress", "conclusion": None})
                    c_race.envelope_sequences[runs_key] = [c_race.envelopes[runs_key], [new_run]]
                o_race = dr.apply_decision(c_race, policy, r_race, 0, set(), now_utc=NOW_UTC)
                self.assertEqual(o_race.result.decision, dr.Decision.WAITING)
                self.assertEqual(c_race.writes, [])

        # 5. Older stale verifier_run_not_started (>= 15 min for both commit_date and updated_at) -> STALE (rebase),
        # while freshly pushed commits (even with an old commit_date!) stay WAITING to avoid racing webhook dispatch.
        runs_java_key = (
            f"repos/refineid/java/actions/workflows/301/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )
        for label, commit_mins_ago, updated_mins_ago, expected_decision in [
            ("fresh 5m stale unstarted waits", 5, 5, dr.Decision.WAITING),
            ("fresh push of old commit waits", 120, 3, dr.Decision.WAITING),
            ("missing updated_at waits fail-closed", 120, None, dr.Decision.WAITING),
            ("older 30m stale unstarted rebases", 30, 30, dr.Decision.STALE),
        ]:
            with self.subTest(case=label):
                c_ts = (NOW_UTC - dt.timedelta(minutes=commit_mins_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
                u_ts = (
                    (NOW_UTC - dt.timedelta(minutes=updated_mins_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    if updated_mins_ago is not None
                    else ""
                )
                pr_j = _make_pr(
                    repo="refineid/java",
                    number=6,
                    branch="dependabot/maven/httpcore5.version-5.5.1",
                    base_sha=OTHER_MAIN_SHA,
                    updated_at=u_ts,
                )
                c_j = FakeClient(
                    json_map={"repos/refineid/java/pulls/6": pr_j},
                    pages={
                        "repos/refineid/java/pulls/6/commits": [
                            _make_commit(
                                parent_sha=OTHER_MAIN_SHA,
                                msg=_commit_msg("org.apache.httpcomponents.core5:httpcore5", "5.5.1", "version-update:semver-minor"),
                                date=c_ts,
                            )
                        ],
                        "repos/refineid/java/pulls/6/files": [
                            {"filename": "pom.xml", "status": "modified", "changes": 2}
                        ],
                    },
                    envelopes={runs_java_key: []},
                    tree_blobs={
                        ("refineid/java", OTHER_MAIN_SHA, "pom.xml"): ("100644", BLOB_OLD_SHA, "<project/>"),
                        ("refineid/java", HEAD_SHA, "pom.xml"): ("100644", BLOB_NEW_SHA, "<project/>"),
                    },
                )
                r_j = dr.evaluate_pr(
                    c_j, policy, "refineid/java", pr_j, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 301},
                    now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
                )
                self.assertEqual(r_j.decision, expected_decision)

    def test_blocked_to_review_recovery_patches_in_place_without_second_ping(self) -> None:
        policy = _make_test_policy()
        dep_jni = (dr.DependencyChange("jni", "0.22.5", "version-update:semver-patch"),)
        dep_jni_next = (dr.DependencyChange("jni", "0.22.6", "version-update:semver-patch"),)
        review_reasons = (
            "native/refineid-android-core/Cargo.lock:cargo_lock_packages_added:android_system_properties",
            "file_outside_allowlist:native/refineid-android-core/Cargo.toml",
        )
        blocked_reasons = ("verifier_run_failure",) + review_reasons

        # 1. Blocked comment already listed all review reasons -> clearing failure to Review PATCHes in place (0 new emails)!
        blocked_marker = dr._status_marker(HEAD_SHA, dr.Decision.BLOCKED, blocked_reasons, dep_jni)
        blocked_body = (
            f"@{policy['maintainer']} Dependabot PR #55 is **Blocked** at `{HEAD_SHA[:12]}` and will not auto-merge.\n\n"
            f"Failed verification run: https://github.com/refineid/android/actions/runs/5501\n\n"
            "Reasons:\n"
            + "\n".join(f"- `{r}`" for r in blocked_reasons)
            + f"\n\n{blocked_marker}"
        )
        res_review = dr.EvaluationResult(
            repo="refineid/android",
            pr_number=55,
            pr_url="https://github.com/refineid/android/pull/55",
            ecosystem="cargo",
            head_sha=HEAD_SHA_2,
            decision=dr.Decision.REVIEW,
            reasons=review_reasons,
            next_action="Hold for maintainer review",
            deps=dep_jni,
            existing_labels=("dependency-failed",),
        )
        c_patch = FakeClient(
            pages={
                "repos/refineid/android/issues/55/comments": [
                    {"id": 701, "user": {"login": policy["app_bot_login"]}, "body": blocked_body}
                ]
            },
            write_handlers={
                ("PATCH", "repos/refineid/android/issues/comments/701"): {"id": 701},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/55/labels"): [],
                ("DELETE", "repos/refineid/android/issues/55/labels/dependency-failed"): None,
            },
        )
        o_patch = dr.apply_decision(c_patch, policy, res_review, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_patch.result.applied_action, "updated alert comment (no re-ping)")
        self.assertIn(("PATCH", "repos/refineid/android/issues/comments/701"), [(m, p) for m, p, _ in c_patch.writes])
        self.assertFalse(any(m == "POST" and p.endswith("/comments") for m, p, _ in c_patch.writes))
        patched_body = next(payload["body"] for m, p, payload in c_patch.writes if m == "PATCH")
        self.assertNotIn("\n\n\n", patched_body)
        self.assertIn("Review and merge, or close.", patched_body)

        # 2. If a newer dependency version arrives on Blocked -> Review, DO POST a fresh alert!
        c_new_dep = FakeClient(
            pages={
                "repos/refineid/android/issues/55/comments": [
                    {"id": 701, "user": {"login": policy["app_bot_login"]}, "body": blocked_body}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/android/issues/55/comments"): {"id": 702},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/55/labels"): [],
                ("DELETE", "repos/refineid/android/issues/55/labels/dependency-failed"): None,
            },
        )
        o_new_dep = dr.apply_decision(
            c_new_dep,
            policy,
            dataclasses.replace(res_review, deps=dep_jni_next),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o_new_dep.result.applied_action, "alerted maintainer")
        self.assertIn(("POST", "repos/refineid/android/issues/55/comments"), [(m, p) for m, p, _ in c_new_dep.writes])

        # 2b. If a brand-new review reason appears with unchanged deps on Blocked -> Review, DO POST a fresh alert!
        c_new_reason = FakeClient(
            pages={
                "repos/refineid/android/issues/55/comments": [
                    {"id": 701, "user": {"login": policy["app_bot_login"]}, "body": blocked_body}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/android/issues/55/comments"): {"id": 702},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/55/labels"): [],
                ("DELETE", "repos/refineid/android/issues/55/labels/dependency-failed"): None,
            },
        )
        o_new_reason = dr.apply_decision(
            c_new_reason,
            policy,
            dataclasses.replace(res_review, reasons=review_reasons + ("sensitive_package:jni",)),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o_new_reason.result.applied_action, "alerted maintainer")
        self.assertIn(("POST", "repos/refineid/android/issues/55/comments"), [(m, p) for m, p, _ in c_new_reason.writes])

        # 3. Legacy Blocked marker (without :deps=) verifies deps via reconstructed :key= digest:
        # matching deps PATCHes cleanly, while a changed dependency version POSTs a fresh alert!
        legacy_key = dr._alert_key(dr.Decision.BLOCKED, blocked_reasons, dep_jni)
        legacy_blocked_body = (
            f"@{policy['maintainer']} Dependabot PR #55 is **Blocked** at `{HEAD_SHA[:12]}` and will not auto-merge.\n\n"
            "Reasons:\n"
            + "\n".join(f"- `{r}`" for r in blocked_reasons)
            + f"\n\n<!-- refineid-automerge-status:head={HEAD_SHA}:decision=Blocked:key={legacy_key} -->"
        )
        c_legacy = FakeClient(
            pages={
                "repos/refineid/android/issues/55/comments": [
                    {"id": 703, "user": {"login": policy["app_bot_login"]}, "body": legacy_blocked_body}
                ]
            },
            write_handlers={
                ("PATCH", "repos/refineid/android/issues/comments/703"): {"id": 703},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/55/labels"): [],
                ("DELETE", "repos/refineid/android/issues/55/labels/dependency-failed"): None,
            },
        )
        o_legacy = dr.apply_decision(c_legacy, policy, res_review, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_legacy.result.applied_action, "updated alert comment (no re-ping)")

        c_legacy_changed = FakeClient(
            pages={
                "repos/refineid/android/issues/55/comments": [
                    {"id": 703, "user": {"login": policy["app_bot_login"]}, "body": legacy_blocked_body}
                ]
            },
            write_handlers={
                ("POST", "repos/refineid/android/issues/55/comments"): {"id": 704},
                ("POST", "repos/refineid/android/labels"): {},
                ("POST", "repos/refineid/android/issues/55/labels"): [],
                ("DELETE", "repos/refineid/android/issues/55/labels/dependency-failed"): None,
            },
        )
        o_legacy_changed = dr.apply_decision(
            c_legacy_changed,
            policy,
            dataclasses.replace(res_review, deps=dep_jni_next),
            0,
            set(),
            now_utc=NOW_UTC,
        )
        self.assertEqual(o_legacy_changed.result.applied_action, "alerted maintainer")
        self.assertIn(
            ("POST", "repos/refineid/android/issues/55/comments"),
            [(m, p) for m, p, _ in c_legacy_changed.writes],
        )

    def test_android_multi_store_cargo_vet_waiting_and_all_store_refresh(self) -> None:
        policy = _make_test_policy()
        runs_key = (
            f"repos/refineid/android/actions/workflows/202/runs?event=pull_request&head_sha={HEAD_SHA}",
            "workflow_runs",
        )
        jobs_key = ("repos/refineid/android/actions/runs/6201/attempts/1/jobs", "jobs")
        arts_key = ("repos/refineid/android/actions/runs/6201/artifacts", "artifacts")
        lock_path = "native/refineid-android-core/Cargo.lock"
        core_store = "native/refineid-android-core/supply-chain"
        rapp_store = "native/refineid-rapp-android/supply-chain"
        old_store_sha = "1" * 64
        new_store_sha = "2" * 64

        def _make_android_vet_client(
            *,
            vet_passed: bool,
            base_sha: str = MAIN_SHA,
            checked_base: str = MAIN_SHA,
            tree_entries: dict[tuple[str, str, str], str] | None = None,
            jobs_override: list[dict[str, Any]] | None = None,
        ) -> tuple[FakeClient, dict[str, Any]]:
            pr = _make_pr(
                repo="refineid/android",
                number=62,
                branch="dependabot/cargo/native/refineid-android-core/serde-1.0.220",
                base_sha=base_sha,
            )
            vet_zip, manifest_sha = _make_vet_artifact_zip(MERGE_SHA, {})
            default_jobs = [
                {
                    "name": "check",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [
                        {"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"}
                    ],
                },
                {
                    "name": "verify-vet",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [
                        {"number": 4, "name": "Run cargo-vet", "conclusion": "success"},
                        {
                            "number": 5,
                            "name": (
                                f"Verify Dependabot pull request on {MERGE_SHA} manifest {manifest_sha}"
                                if vet_passed
                                else f"Verify Dependabot pull request on {MERGE_SHA}"
                            ),
                            "conclusion": "success" if vet_passed else "skipped",
                        },
                    ],
                },
            ]
            c = FakeClient(
                json_map={
                    "repos/refineid/android/pulls/62": pr,
                    "repos/refineid/android/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                    f"repos/refineid/android/git/commits/{MERGE_SHA}": {
                        "sha": MERGE_SHA,
                        "parents": [{"sha": checked_base}, {"sha": HEAD_SHA}],
                    },
                },
                pages={
                    "repos/refineid/android/pulls/62/commits": [_make_commit(parent_sha=checked_base)],
                    "repos/refineid/android/pulls/62/files": [
                        {"filename": lock_path, "status": "modified", "changes": 2, "sha": BLOB_NEW_SHA}
                    ],
                    "repos/refineid/android/issues/62/comments": [],
                },
                envelopes={
                    runs_key: [
                        {
                            "id": 6201,
                            "run_number": 1,
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "success",
                            "event": "pull_request",
                            "head_branch": pr["head"]["ref"],
                            "head_sha": HEAD_SHA,
                            "head_repository": {"full_name": "refineid/android"},
                            "pull_requests": [{"number": 62}],
                            "html_url": "https://github.com/refineid/android/actions/runs/6201",
                        }
                    ],
                    jobs_key: jobs_override if jobs_override is not None else default_jobs,
                    arts_key: [{"id": 6210, "name": f"vet-imports-{MERGE_SHA}-a1-{manifest_sha}", "expired": False}],
                },
                tree_blobs={
                    ("refineid/android", checked_base, lock_path): ("100644", BLOB_OLD_SHA, VALID_CARGO_LOCK_OLD),
                    ("refineid/android", HEAD_SHA, lock_path): ("100644", BLOB_NEW_SHA, VALID_CARGO_LOCK_NEW),
                },
                tree_entries=tree_entries or {},
                artifact_zips={
                    ("refineid/android", 6210): vet_zip,
                },
            )
            return c, pr

        # 1. Both `check` and `verify-vet` pass with valid artifact -> ELIGIBLE for silent auto-merge!
        c_ok, pr_ok = _make_android_vet_client(vet_passed=True)
        r_ok = dr.evaluate_pr(
            c_ok, policy, "refineid/android", pr_ok, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_ok.decision, dr.Decision.ELIGIBLE, r_ok.reasons)

        # 2. Unvetted PR when NO vet store changed on main -> stays WAITING (no wasted rebase)!
        c_none, pr_none = _make_android_vet_client(
            vet_passed=False,
            base_sha=OTHER_MAIN_SHA,
            checked_base=OTHER_MAIN_SHA,
            tree_entries={
                ("refineid/android", OTHER_MAIN_SHA, core_store): old_store_sha,
                ("refineid/android", MAIN_SHA, core_store): old_store_sha,
                ("refineid/android", OTHER_MAIN_SHA, rapp_store): old_store_sha,
                ("refineid/android", MAIN_SHA, rapp_store): old_store_sha,
            },
        )
        r_none = dr.evaluate_pr(
            c_none, policy, "refineid/android", pr_none, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_none.decision, dr.Decision.WAITING)
        self.assertIn("waiting_for_vet", r_none.reasons)

        # 3. Unvetted PR when ANY configured vet store changed on main (matches repo-wide verify-vet!) -> STALE!
        c_other, pr_other = _make_android_vet_client(
            vet_passed=False,
            base_sha=OTHER_MAIN_SHA,
            checked_base=OTHER_MAIN_SHA,
            tree_entries={
                ("refineid/android", OTHER_MAIN_SHA, core_store): old_store_sha,
                ("refineid/android", MAIN_SHA, core_store): old_store_sha,
                ("refineid/android", OTHER_MAIN_SHA, rapp_store): old_store_sha,
                ("refineid/android", MAIN_SHA, rapp_store): new_store_sha,
            },
        )
        r_other = dr.evaluate_pr(
            c_other, policy, "refineid/android", pr_other, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_other.decision, dr.Decision.STALE)
        self.assertTrue(
            any(r.startswith(f"vet_store_updated_on_main:{rapp_store}:") for r in r_other.reasons),
            r_other.reasons,
        )

        # 4. Missing verify-vet job, skipped verify-vet job, or divergent SHAs across check/verify-vet ALL fail closed!
        c_miss, pr_miss = _make_android_vet_client(
            vet_passed=True,
            jobs_override=[
                {
                    "name": "check",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [{"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"}],
                }
            ],
        )
        r_miss = dr.evaluate_pr(
            c_miss, policy, "refineid/android", pr_miss, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_miss.decision, dr.Decision.BLOCKED)
        self.assertIn("missing_required_jobs:verify-vet", r_miss.reasons)

        c_skip, pr_skip = _make_android_vet_client(
            vet_passed=True,
            jobs_override=[
                {
                    "name": "check",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [{"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"}],
                },
                {"name": "verify-vet", "status": "completed", "conclusion": "skipped", "steps": []},
            ],
        )
        r_skip = dr.evaluate_pr(
            c_skip, policy, "refineid/android", pr_skip, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_skip.decision, dr.Decision.BLOCKED)
        self.assertIn("required_job_not_success:verify-vet:skipped", r_skip.reasons)

        c_div, pr_div = _make_android_vet_client(
            vet_passed=True,
            jobs_override=[
                {
                    "name": "check",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [{"number": 12, "name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"}],
                },
                {
                    "name": "verify-vet",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [
                        {"number": 5, "name": f"Verify Dependabot pull request on {OTHER_MAIN_SHA}", "conclusion": "success"}
                    ],
                },
            ],
        )
        r_div = dr.evaluate_pr(
            c_div, policy, "refineid/android", pr_div, MAIN_SHA, {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_div.decision, dr.Decision.BLOCKED)
        self.assertIn("divergent_checked_sha_across_jobs:2", r_div.reasons)

    def test_vet_imports_artifact_provenance_cas_commit_recovery_and_security(self) -> None:
        policy = _make_test_policy()
        old_imports = '# cargo-vet imports lock\n\n[[audits.mozilla.audits.serde]]\nversion = "1.0.219"\n'
        new_imports = (
            '# cargo-vet imports lock\n\n[[audits.mozilla.audits.serde]]\nversion = "1.0.219"\n\n'
            '[[audits.mozilla.audits.serde]]\ndelta = "1.0.219 -> 1.0.220"\ncriteria = "safe-to-deploy"\n'
        )
        new_imports_bytes = new_imports.encode("utf-8")
        new_head_sha = "9" * 64

        # 1. Valid refreshed imports.lock artifact -> CAS GraphQL createCommitOnBranch + live-main check + squash-merge!
        c_ok, pr_ok = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={
                ("GRAPHQL", "createCommitOnBranch"): new_head_sha,
                ("PUT", "repos/refineid/core/pulls/10/merge"): {"merged": True, "sha": LANDED_SHA},
            },
        )
        c_ok.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_ok = dr.evaluate_pr(
            c_ok, policy, "refineid/core", pr_ok, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_ok.decision, dr.Decision.ELIGIBLE, r_ok.reasons)
        self.assertEqual(r_ok.vet_imports_files, (("supply-chain/imports.lock", new_imports_bytes),))
        pr_after_commit = copy.deepcopy(pr_ok)
        pr_after_commit["head"]["sha"] = new_head_sha
        c_ok.json_sequences["repos/refineid/core/pulls/10"] = [pr_ok, pr_after_commit]
        out_ok = dr.apply_decision(c_ok, policy, r_ok, 0, set(), now_utc=NOW_UTC)
        self.assertFalse(out_ok.halt_repo, out_ok.error)
        self.assertTrue(out_ok.merge_consumed)
        self.assertEqual(len(c_ok.branch_commits), 1)
        self.assertEqual(c_ok.branch_commits[0][2], HEAD_SHA)
        self.assertEqual(c_ok.branch_commits[0][3], dr.CONTROLLER_VET_COMMIT_HEADLINE)
        merge_call = [w for w in c_ok.writes if w[0] == "PUT" and w[1].endswith("/merge")][0]
        self.assertEqual((merge_call[2] or {})["sha"], new_head_sha)
        # Zero force-PATCH writes anywhere!
        self.assertFalse(any(m == "PATCH" and "/git/refs/" in p for m, p, _ in c_ok.writes))

        # 2. H1: main advances AFTER createCommitOnBranch (AND on no-commit path), or human hold added during commit -> aborts without merging!
        c_adv, pr_adv = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={
                ("GRAPHQL", "createCommitOnBranch"): new_head_sha,
            },
        )
        c_adv.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_adv = dr.evaluate_pr(
            c_adv, policy, "refineid/core", pr_adv, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        c_adv.json_sequences["repos/refineid/core/pulls/10"] = [pr_adv, pr_after_commit]
        c_adv.json_sequences["repos/refineid/core/git/ref/heads/main"] = [
            {"object": {"sha": MAIN_SHA}},       # pre-commit check
            {"object": {"sha": OTHER_MAIN_SHA}}, # immediate pre-merge recheck!
        ]
        out_adv = dr.apply_decision(c_adv, policy, r_adv, 0, set(), now_utc=NOW_UTC)
        self.assertTrue(out_adv.halt_repo)
        self.assertIn("main_advanced_before_merge", out_adv.result.reasons)
        self.assertEqual(c_adv.writes, [])

        # H1b: No-commit path (empty artifact manifest) STILL runs unconditional pre-merge main recheck!
        c_nocommit, pr_nocommit = _make_cargo_eligible_client()
        r_nocommit = dr.evaluate_pr(
            c_nocommit, policy, "refineid/core", pr_nocommit, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        c_nocommit.json_sequences["repos/refineid/core/git/ref/heads/main"] = [
            {"object": {"sha": MAIN_SHA}},
            {"object": {"sha": OTHER_MAIN_SHA}},
        ]
        out_nocommit = dr.apply_decision(c_nocommit, policy, r_nocommit, 0, set(), now_utc=NOW_UTC)
        self.assertTrue(out_nocommit.halt_repo)
        self.assertIn("main_advanced_before_merge", out_nocommit.result.reasons)
        self.assertEqual(c_nocommit.writes, [])

        # H1c: Human hold applied between createCommitOnBranch and first PUT /merge aborts cleanly!
        c_hold_mid, pr_hold_mid = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={("GRAPHQL", "createCommitOnBranch"): new_head_sha},
        )
        c_hold_mid.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_hold_mid = dr.evaluate_pr(
            c_hold_mid, policy, "refineid/core", pr_hold_mid, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        pr_held_after = copy.deepcopy(pr_after_commit)
        pr_held_after["labels"] = [{"name": "hold"}]
        c_hold_mid.json_sequences["repos/refineid/core/pulls/10"] = [pr_hold_mid, pr_held_after]
        out_hold_mid = dr.apply_decision(c_hold_mid, policy, r_hold_mid, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(out_hold_mid.result.decision, dr.Decision.REVIEW)
        self.assertIn("pr_state_changed_before_merge", out_hold_mid.result.reasons)
        self.assertEqual(c_hold_mid.writes, [])

        # H1d: Stale REST pulls/{n}.head.sha immediately after createCommitOnBranch retries until synced,
        # while any unexpected third SHA still aborts immediately without merging.
        c_lag, pr_lag = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={
                ("GRAPHQL", "createCommitOnBranch"): new_head_sha,
                ("PUT", "repos/refineid/core/pulls/10/merge"): {"merged": True, "sha": LANDED_SHA},
            },
        )
        c_lag.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_lag = dr.evaluate_pr(
            c_lag, policy, "refineid/core", pr_lag, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        # pre-commit check sees pr_lag, first two post-commit rechecks still see pre-commit head, third syncs.
        c_lag.json_sequences["repos/refineid/core/pulls/10"] = [pr_lag, pr_lag, pr_lag, pr_after_commit]
        with unittest.mock.patch.object(dr.time, "sleep"):
            out_lag = dr.apply_decision(c_lag, policy, r_lag, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(out_lag.result.decision, dr.Decision.ELIGIBLE)
        self.assertTrue(out_lag.merge_consumed)
        self.assertFalse(out_lag.halt_repo, out_lag.error)
        merge_lag = [w for w in c_lag.writes if w[0] == "PUT" and w[1].endswith("/merge")]
        self.assertEqual(len(merge_lag), 1)
        self.assertEqual((merge_lag[0][2] or {})["sha"], new_head_sha)

        c_third, pr_third = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={("GRAPHQL", "createCommitOnBranch"): new_head_sha},
        )
        c_third.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_third = dr.evaluate_pr(
            c_third, policy, "refineid/core", pr_third, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        pr_third_sha = copy.deepcopy(pr_after_commit)
        pr_third_sha["head"]["sha"] = "f" * 64
        c_third.json_sequences["repos/refineid/core/pulls/10"] = [pr_third, pr_third_sha]
        with unittest.mock.patch.object(dr.time, "sleep") as sleep_mock:
            out_third = dr.apply_decision(c_third, policy, r_third, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(out_third.result.decision, dr.Decision.UNKNOWN)
        self.assertIn("pr_state_changed_before_merge", out_third.result.reasons)
        self.assertEqual(c_third.writes, [])
        sleep_mock.assert_not_called()

        # 3. H2/M2: Merge timeout recovers ONLY when merged PR head matches merge_target_sha (rejects mismatched head)!
        c_to, pr_to = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={
                ("GRAPHQL", "createCommitOnBranch"): new_head_sha,
                ("PUT", "repos/refineid/core/pulls/10/merge"): TimeoutError("read timed out"),
            },
        )
        c_to.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_to = dr.evaluate_pr(
            c_to, policy, "refineid/core", pr_to, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        merged_pr = copy.deepcopy(pr_after_commit)
        merged_pr.update({"state": "closed", "merged": True, "merge_commit_sha": LANDED_SHA})
        c_to.json_sequences["repos/refineid/core/pulls/10"] = [pr_to, pr_after_commit, merged_pr]
        out_to = dr.apply_decision(c_to, policy, r_to, 0, set(), now_utc=NOW_UTC)
        self.assertFalse(out_to.halt_repo, out_to.error)
        self.assertTrue(out_to.merge_consumed)
        self.assertIn(f"merged ({LANDED_SHA[:12]})", out_to.result.applied_action or "")

        # M2 negative: Timeout where PR merged with a DIFFERENT head SHA stays UNKNOWN and halts!
        c_to_bad, pr_to_bad = _make_cargo_eligible_client(
            vet_files={"supply-chain/imports.lock": new_imports_bytes},
            write_handlers={
                ("GRAPHQL", "createCommitOnBranch"): new_head_sha,
                ("PUT", "repos/refineid/core/pulls/10/merge"): TimeoutError("read timed out"),
            },
        )
        c_to_bad.tree_blobs[("refineid/core", MAIN_SHA, "supply-chain/imports.lock")] = ("100644", "5" * 64, old_imports)
        r_to_bad = dr.evaluate_pr(
            c_to_bad, policy, "refineid/core", pr_to_bad, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        mismatched_merged = copy.deepcopy(pr_to_bad)
        mismatched_merged.update({"state": "closed", "merged": True, "merge_commit_sha": LANDED_SHA})
        c_to_bad.json_sequences["repos/refineid/core/pulls/10"] = [pr_to_bad, pr_after_commit, mismatched_merged]
        out_to_bad = dr.apply_decision(c_to_bad, policy, r_to_bad, 0, set(), now_utc=NOW_UTC)
        self.assertTrue(out_to_bad.halt_repo)
        self.assertEqual(out_to_bad.result.decision, dr.Decision.UNKNOWN)

        # 4. M1: Interrupted controller intermediate commit (2 commits: Dependabot + bot [dependabot skip] imports.lock)
        #    recovers cleanly to STALE -> @dependabot rebase, while a rogue/human 2nd commit still fails closed to REVIEW!
        bot_commit = {
            "sha": new_head_sha,
            "author": {"login": policy["app_bot_login"]},
            "committer": {"login": "web-flow"},
            "parents": [{"sha": HEAD_SHA}],
            "commit": {
                "message": dr.CONTROLLER_VET_COMMIT_HEADLINE,
                "committer": {"date": "2026-12-13T17:10:00Z"},
                "verification": {"verified": True},
            },
        }
        pr_rec = _make_pr(head_sha=new_head_sha, commits=2, changed_files=2)
        c_rec, _ = _make_cargo_eligible_client(pr=pr_rec, head_sha=new_head_sha)
        c_rec.pages["repos/refineid/core/pulls/10/commits"] = [_make_commit(sha=HEAD_SHA, parent_sha=MAIN_SHA), bot_commit]
        c_rec.pages["repos/refineid/core/pulls/10/files"] = [
            {"filename": "Cargo.lock", "status": "modified", "changes": 4, "sha": BLOB_NEW_SHA},
            {"filename": "supply-chain/imports.lock", "status": "modified", "changes": 3, "sha": "7" * 64},
        ]
        c_rec.json_map[f"repos/refineid/core/compare/{HEAD_SHA}...{new_head_sha}"] = {
            "files": [{"filename": "supply-chain/imports.lock", "status": "modified"}]
        }
        r_rec = dr.evaluate_pr(
            c_rec, policy, "refineid/core", pr_rec, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_rec.decision, dr.Decision.STALE, r_rec.reasons)
        self.assertIn("recovered_interrupted_vet_imports_commit", r_rec.reasons)

        # Rogue file in 2nd commit MUST NOT recover -> REVIEW!
        c_rec.json_map[f"repos/refineid/core/compare/{HEAD_SHA}...{new_head_sha}"] = {
            "files": [{"filename": "supply-chain/config.toml", "status": "modified"}]
        }
        r_rogue = dr.evaluate_pr(
            c_rec, policy, "refineid/core", pr_rec, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_rogue.decision, dr.Decision.REVIEW, r_rogue.reasons)
        self.assertIn("multi_commit_pr:2", r_rogue.reasons)

        # 5. H3: Sibling-job spoofed artifact with internally consistent digests is REJECTED because
        #    manifest.json SHA-256 does not match the digest bound in verify-vet's step name!
        c_spoof, pr_spoof = _make_cargo_eligible_client()
        spoof_zip, _spoof_sha = _make_vet_artifact_zip(MERGE_SHA, {"supply-chain/imports.lock": new_imports_bytes})
        c_spoof.artifact_zips[("refineid/core", 9101)] = spoof_zip
        r_spoof = dr.evaluate_pr(
            c_spoof, policy, "refineid/core", pr_spoof, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_spoof.decision, dr.Decision.BLOCKED)
        self.assertIn("vet_imports_artifact_invalid:manifest_digest_mismatch", r_spoof.reasons)

        # 6. M5: Expired artifact (e.g. after >7d hold) or pre-rollout run without manifest SHA -> STALE (bounded recovery)!
        c_exp, pr_exp = _make_cargo_eligible_client()
        c_exp.envelopes[("repos/refineid/core/actions/runs/9001/artifacts", "artifacts")][0]["expired"] = True
        r_exp = dr.evaluate_pr(
            c_exp, policy, "refineid/core", pr_exp, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_exp.decision, dr.Decision.STALE, r_exp.reasons)
        self.assertIn("vet_imports_artifact_expired_or_legacy", r_exp.reasons)

        c_legacy, pr_legacy = _make_cargo_eligible_client()
        c_legacy.envelopes[("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")][1]["steps"] = [
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"}
        ]
        r_legacy = dr.evaluate_pr(
            c_legacy, policy, "refineid/core", pr_legacy, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_legacy.decision, dr.Decision.STALE, r_legacy.reasons)
        self.assertIn("vet_imports_artifact_expired_or_legacy", r_legacy.reasons)

        # Freshly missing artifact on a new manifest-bound run still fails closed as BLOCKED!
        c_no_art, pr_no_art = _make_cargo_eligible_client()
        c_no_art.envelopes[("repos/refineid/core/actions/runs/9001/artifacts", "artifacts")] = []
        r_no_art = dr.evaluate_pr(
            c_no_art, policy, "refineid/core", pr_no_art, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_no_art.decision, dr.Decision.BLOCKED)
        self.assertIn("vet_imports_artifact_missing", r_no_art.reasons)

        # 7. L3: Comprehensive ZIP & manifest security rejection tests!
        z_bad_sha, m_bad_sha = _make_vet_artifact_zip(OTHER_MAIN_SHA, {})
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "checked_merge_sha_mismatch"):
            dr.verify_vet_imports_artifact(z_bad_sha, MERGE_SHA, ["supply-chain"], m_bad_sha)

        z_disallowed, m_disallowed = _make_vet_artifact_zip(MERGE_SHA, {"supply-chain/config.toml": b"[cargo-vet]\n"})
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "disallowed_import_path"):
            dr.verify_vet_imports_artifact(z_disallowed, MERGE_SHA, ["supply-chain"], m_disallowed)

        z_bad_keys, m_bad_keys = _make_vet_artifact_zip(MERGE_SHA, {"supply-chain/imports.lock": b"[exemptions]\n"})
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "unexpected_imports_keys"):
            dr.verify_vet_imports_artifact(z_bad_keys, MERGE_SHA, ["supply-chain"], m_bad_keys)

        z_bad_toml, m_bad_toml = _make_vet_artifact_zip(MERGE_SHA, {"supply-chain/imports.lock": b"not = [valid\n"})
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "invalid_imports_toml"):
            dr.verify_vet_imports_artifact(z_bad_toml, MERGE_SHA, ["supply-chain"], m_bad_toml)

        # File digest mismatch inside manifest
        bad_dig_manifest = json.dumps(
            {"schema_version": 1, "checked_merge_sha": MERGE_SHA, "files": {"supply-chain/imports.lock": "0" * 64}}
        ).encode("utf-8")
        dig_buf = io.BytesIO()
        with zipfile.ZipFile(dig_buf, "w") as zf:
            zf.writestr("manifest.json", bad_dig_manifest)
            zf.writestr("supply-chain/imports.lock", new_imports_bytes)
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "digest_mismatch"):
            dr.verify_vet_imports_artifact(
                dig_buf.getvalue(), MERGE_SHA, ["supply-chain"], hashlib.sha256(bad_dig_manifest).hexdigest()
            )

        # Duplicate member
        dup_buf = io.BytesIO()
        with zipfile.ZipFile(dup_buf, "w") as zf:
            zf.writestr("manifest.json", b"{}")
            zf.writestr("manifest.json", b"{}")
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "duplicate_member"):
            dr.verify_vet_imports_artifact(dup_buf.getvalue(), MERGE_SHA, ["supply-chain"], "0" * 64)

        # Path traversal
        trav_buf = io.BytesIO()
        with zipfile.ZipFile(trav_buf, "w") as zf:
            zf.writestr("../escape.txt", b"x")
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "unsafe_member_path"):
            dr.verify_vet_imports_artifact(trav_buf.getvalue(), MERGE_SHA, ["supply-chain"], "0" * 64)

        # Directory count overflow
        dir_buf = io.BytesIO()
        with zipfile.ZipFile(dir_buf, "w") as zf:
            for i in range(dr.VET_ARTIFACT_MAX_FILES + 1):
                zf.writestr(f"d{i}/", b"")
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "too_many_files"):
            dr.verify_vet_imports_artifact(dir_buf.getvalue(), MERGE_SHA, ["supply-chain"], "0" * 64)

        # Symlink member
        sym_buf = io.BytesIO()
        with zipfile.ZipFile(sym_buf, "w") as zf:
            zi = zipfile.ZipInfo("manifest.json")
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, b"{}")
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "symlink_member"):
            dr.verify_vet_imports_artifact(sym_buf.getvalue(), MERGE_SHA, ["supply-chain"], "0" * 64)

        # Oversized ZIP
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "zip_oversized"):
            dr.verify_vet_imports_artifact(b"x" * (dr.VET_ARTIFACT_MAX_ZIP_BYTES + 1), MERGE_SHA, ["supply-chain"], "0" * 64)

        # Bounded decompression (highly compressible payload > VET_ARTIFACT_MAX_UNCOMPRESSED_BYTES)
        bomb_buf = io.BytesIO()
        with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", b"a" * (dr.VET_ARTIFACT_MAX_UNCOMPRESSED_BYTES + 64))
        with self.assertRaisesRegex(dr.VetArtifactValidationError, "uncompressed_oversized"):
            dr.verify_vet_imports_artifact(bomb_buf.getvalue(), MERGE_SHA, ["supply-chain"], "0" * 64)

        self.assertTrue(dr._is_allowed_artifact_redirect("https://productionresultssa0.blob.core.windows.net/x"))
        self.assertTrue(dr._is_allowed_artifact_redirect("https://objects.githubusercontent.com/x"))
        self.assertFalse(dr._is_allowed_artifact_redirect("http://productionresultssa0.blob.core.windows.net/x"))
        self.assertFalse(dr._is_allowed_artifact_redirect("https://evil.example/artifact.zip"))

        # 8. M1: Aged waiting-for-vet run (>=28d from original created_at, even when a recent rerun
        #    updated run_started_at!) triggers bounded STALE rebase so PR gets a fresh rerun-eligible run!
        c_aged, pr_aged = _make_cargo_eligible_client()
        runs_key = (f"repos/refineid/core/actions/workflows/101/runs?event=pull_request&head_sha={HEAD_SHA}", "workflow_runs")
        c_aged.envelopes[runs_key][0]["created_at"] = (NOW_UTC - dt.timedelta(days=29)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c_aged.envelopes[runs_key][0]["run_started_at"] = (NOW_UTC - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c_aged.envelopes[("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")][1]["steps"] = [
            {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"}
        ]
        r_aged = dr.evaluate_pr(
            c_aged, policy, "refineid/core", pr_aged, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_aged.decision, dr.Decision.STALE, r_aged.reasons)
        self.assertIn("vet_run_aged_for_rerun_refresh", r_aged.reasons)

        # 8b. M2 (Pass 4): Pre-onboarding Android Cargo run (missing verify-vet because checked_base_sha
        #     predates native/*/supply-chain/ on main) recovers cleanly to STALE -> bounded rebase once
        #     live main has all configured vet stores; a post-onboarding run missing verify-vet stays BLOCKED!
        android_live = _load_live_policy()
        android_stores = android_live["repositories"]["refineid/android"]["ecosystems"]["cargo"]["vet_store_paths"]
        android_pr = _make_pr(
            repo="refineid/android",
            number=55,
            branch="dependabot/cargo/native/refineid-android-core/serde-1.0.220",
            head_sha=HEAD_SHA,
            base_sha=OTHER_MAIN_SHA,
            merge_commit_sha=MERGE_SHA,
        )
        android_pre_client = FakeClient(
            json_map={
                "repos/refineid/android/pulls/55": android_pr,
                "repos/refineid/android/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
                f"repos/refineid/android/git/commits/{MERGE_SHA}": {
                    "sha": MERGE_SHA,
                    "parents": [{"sha": OTHER_MAIN_SHA}, {"sha": HEAD_SHA}],
                },
            },
            pages={
                "repos/refineid/android/pulls/55/commits": [
                    _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA, date="2026-12-13T17:00:00Z")
                ],
                "repos/refineid/android/pulls/55/files": [
                    {
                        "filename": "native/refineid-android-core/Cargo.lock",
                        "status": "modified",
                        "changes": 2,
                        "sha": BLOB_NEW_SHA,
                    }
                ],
                "repos/refineid/android/issues/55/comments": [],
            },
            envelopes={
                (
                    f"repos/refineid/android/actions/workflows/202/runs?event=pull_request&head_sha={HEAD_SHA}",
                    "workflow_runs",
                ): [
                    {
                        "id": 9551,
                        "run_number": 55,
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "success",
                        "event": "pull_request",
                        "created_at": "2026-12-13T17:01:00Z",
                        "run_started_at": "2026-12-13T17:01:00Z",
                        "head_branch": android_pr["head"]["ref"],
                        "head_sha": HEAD_SHA,
                        "head_repository": {"full_name": "refineid/android"},
                        "pull_requests": [{"number": 55}],
                        "html_url": "https://github.com/refineid/android/actions/runs/9551",
                    }
                ],
                ("repos/refineid/android/actions/runs/9551/attempts/1/jobs", "jobs"): [
                    {
                        "name": "check",
                        "conclusion": "success",
                        "steps": [
                            {"name": f"Run the full quality floor on {MERGE_SHA}", "conclusion": "success"},
                        ],
                    }
                ],
            },
            tree_blobs={
                ("refineid/android", OTHER_MAIN_SHA, "native/refineid-android-core/Cargo.lock"): (
                    "100644",
                    BLOB_OLD_SHA,
                    VALID_CARGO_LOCK_OLD,
                ),
                ("refineid/android", HEAD_SHA, "native/refineid-android-core/Cargo.lock"): (
                    "100644",
                    BLOB_NEW_SHA,
                    VALID_CARGO_LOCK_NEW,
                ),
            },
            tree_entries={
                **{("refineid/android", MAIN_SHA, sp): f"1{i}" * 20 for i, sp in enumerate(android_stores)},
                # Pre-onboarding checked_base_sha has NO supply-chain/ trees yet!
                **{("refineid/android", OTHER_MAIN_SHA, sp): None for sp in android_stores},
            },
        )
        r_pre = dr.evaluate_pr(
            android_pre_client,
            android_live,
            "refineid/android",
            android_pr,
            MAIN_SHA,
            {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_pre.decision, dr.Decision.STALE, r_pre.reasons)
        self.assertIn("pre_onboarding_missing_verify_vet", r_pre.reasons)

        # Post-onboarding run missing verify-vet (checked_base_sha ALREADY has all vet stores) stays BLOCKED!
        for i, sp in enumerate(android_stores):
            android_pre_client.tree_entries[("refineid/android", OTHER_MAIN_SHA, sp)] = f"2{i}" * 20
        r_post_missing = dr.evaluate_pr(
            android_pre_client,
            android_live,
            "refineid/android",
            android_pr,
            MAIN_SHA,
            {".github/workflows/check.yml": 202},
            now_utc=NOW_UTC,
            mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_post_missing.decision, dr.Decision.BLOCKED, r_post_missing.reasons)
        self.assertIn("missing_required_jobs:verify-vet", r_post_missing.reasons)

        # 9. H2: Policy holds authoritative vet-artifact-producing workflows for manual review across all 4 Rust repos!
        live = _load_live_policy()
        for rname, wf_list in (
            ("refineid/core", (".github/workflows/dependabot-verify.yml", ".github/workflows/refresh-vet-imports.yml")),
            ("refineid/unix", (".github/workflows/dependabot-verify.yml", ".github/workflows/refresh-vet-imports.yml")),
            ("refineid/windows", (".github/workflows/dependabot-verify.yml", ".github/workflows/refresh-vet-imports.yml")),
            ("refineid/android", (".github/workflows/check.yml", ".github/workflows/refresh-vet-imports.yml")),
        ):
            gh_eco = live["repositories"][rname]["ecosystems"]["github_actions"]
            for wf_path in wf_list:
                self.assertNotIn(wf_path, gh_eco["allowed_workflow_files"])
                self.assertIn(wf_path, gh_eco["excluded_workflow_files"])

    def test_verified_controller_base_merge_commits_and_update_branch_security(self) -> None:
        policy = _make_test_policy()
        merge_head_1 = "e1" * 32
        merge_head_2 = "e2" * 32

        def _bot_merge(sha: str, prev_sha: str, base_sha: str, **overrides: Any) -> dict[str, Any]:
            c = {
                "sha": sha,
                "author": {"login": policy["app_bot_login"]},
                "committer": {"login": "web-flow"},
                "parents": [{"sha": prev_sha}, {"sha": base_sha}],
                "commit": {
                    "message": "Merge branch 'main' into dependabot/cargo/serde-1.0.220",
                    "committer": {"date": "2026-12-13T17:05:00Z"},
                    "verification": {"verified": True},
                },
            }
            c.update(overrides)
            return c

        # 1. Verified 2-commit PR ([dependabot root, bot Merge branch 'main' into ...]) on live main -> ELIGIBLE!
        pr_2 = _make_pr(head_sha=merge_head_1, commits=2)
        c_2, _ = _make_cargo_eligible_client(pr=pr_2, head_sha=merge_head_1)
        c_2.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
            _bot_merge(merge_head_1, HEAD_SHA, MAIN_SHA),
        ]
        r_2 = dr.evaluate_pr(
            c_2, policy, "refineid/core", pr_2, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_2.decision, dr.Decision.ELIGIBLE, r_2.reasons)
        self.assertEqual(r_2.branch_update_commits, 1)

        # 2. Verified 3-commit PR ([dependabot, merge_1, merge_2]) where merge_2 merged live main -> ELIGIBLE!
        pr_3 = _make_pr(head_sha=merge_head_2, commits=3)
        c_3, _ = _make_cargo_eligible_client(pr=pr_3, head_sha=merge_head_2)
        c_3.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
            _bot_merge(merge_head_1, HEAD_SHA, OTHER_MAIN_SHA),
            _bot_merge(merge_head_2, merge_head_1, MAIN_SHA),
        ]
        r_3 = dr.evaluate_pr(
            c_3, policy, "refineid/core", pr_3, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_3.decision, dr.Decision.ELIGIBLE, r_3.reasons)
        self.assertEqual(r_3.branch_update_commits, 2)

        # 3. Verified base-merge commit behind live main -> STALE (never ELIGIBLE)!
        c_behind, _ = _make_cargo_eligible_client(pr=pr_2, head_sha=merge_head_1)
        c_behind.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
            _bot_merge(merge_head_1, HEAD_SHA, OTHER_MAIN_SHA),
        ]
        c_behind.tree_blobs[("refineid/core", OTHER_MAIN_SHA, "Cargo.lock")] = ("100644", BLOB_OLD_SHA, VALID_CARGO_LOCK_OLD)
        r_behind = dr.evaluate_pr(
            c_behind, policy, "refineid/core", pr_2, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_behind.decision, dr.Decision.STALE, r_behind.reasons)
        self.assertTrue(any(r.startswith("pr_commit_parent_behind_main:") for r in r_behind.reasons))

        # 4. Security denials: rogue author, unverified sig, bad message, non-linear parent, > 1 + max_rebases -> REVIEW!
        for case, bad_commit in [
            ("untrusted author", _bot_merge(merge_head_1, HEAD_SHA, MAIN_SHA, author={"login": "evil-user"})),
            ("unverified signature", _bot_merge(
                merge_head_1, HEAD_SHA, MAIN_SHA,
                commit={"message": "Merge branch 'main' into x", "committer": {"date": "2026-12-13T17:05:00Z"}, "verification": {"verified": False}},
            )),
            ("untrusted committer", _bot_merge(merge_head_1, HEAD_SHA, MAIN_SHA, committer={"login": "evil-user"})),
            ("non-merge headline", _bot_merge(
                merge_head_1, HEAD_SHA, MAIN_SHA,
                commit={"message": "Sneaky commit", "committer": {"date": "2026-12-13T17:05:00Z"}, "verification": {"verified": True}},
            )),
            ("wrong branch headline", _bot_merge(
                merge_head_1, HEAD_SHA, MAIN_SHA,
                commit={"message": "Merge branch 'main' into wrong-branch", "committer": {"date": "2026-12-13T17:05:00Z"}, "verification": {"verified": True}},
            )),
            ("non-linear parent", _bot_merge(merge_head_1, OTHER_MAIN_SHA, MAIN_SHA)),
            ("single parent", _bot_merge(merge_head_1, HEAD_SHA, MAIN_SHA, parents=[{"sha": HEAD_SHA}])),
        ]:
            with self.subTest(case=case):
                c_bad, _ = _make_cargo_eligible_client(pr=pr_2, head_sha=merge_head_1)
                c_bad.pages["repos/refineid/core/pulls/10/commits"] = [
                    _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
                    bad_commit,
                ]
                r_bad = dr.evaluate_pr(
                    c_bad, policy, "refineid/core", pr_2, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
                    now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
                )
                self.assertEqual(r_bad.decision, dr.Decision.REVIEW, f"{case}: {r_bad.reasons}")
                self.assertIn("multi_commit_pr:2", r_bad.reasons)

        # 4b. Over-budget commit chain (4 base merges when max_rebases=3) -> REVIEW (`multi_commit_pr:5`)!
        mh3, mh4 = "e3" * 32, "e4" * 32
        pr_5 = _make_pr(head_sha=mh4, commits=5)
        c_5, _ = _make_cargo_eligible_client(pr=pr_5, head_sha=mh4)
        c_5.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
            _bot_merge(merge_head_1, HEAD_SHA, OTHER_MAIN_SHA),
            _bot_merge(merge_head_2, merge_head_1, OTHER_MAIN_SHA),
            _bot_merge(mh3, merge_head_2, OTHER_MAIN_SHA),
            _bot_merge(mh4, mh3, MAIN_SHA),
        ]
        r_5 = dr.evaluate_pr(
            c_5, policy, "refineid/core", pr_5, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_5.decision, dr.Decision.REVIEW, r_5.reasons)
        self.assertIn("multi_commit_pr:5", r_5.reasons)

        # 4c. Surviving unauthorized file in a 2-commit base-merge PR is caught by Step 4 (`file_outside_allowlist`)!
        c_evil, _ = _make_cargo_eligible_client(pr=_make_pr(head_sha=merge_head_1, commits=2, changed_files=2), head_sha=merge_head_1)
        c_evil.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
            _bot_merge(merge_head_1, HEAD_SHA, MAIN_SHA),
        ]
        c_evil.pages["repos/refineid/core/pulls/10/files"].append(
            {"filename": "src/lib.rs", "status": "modified", "changes": 1, "sha": "8" * 64}
        )
        r_evil = dr.evaluate_pr(
            c_evil, policy, "refineid/core", _make_pr(head_sha=merge_head_1, commits=2, changed_files=2),
            MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101}, now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_evil.decision, dr.Decision.REVIEW, r_evil.reasons)
        self.assertIn("file_outside_allowlist:src/lib.rs", r_evil.reasons)

        # 5. End-to-end 3-commit interrupted M2 chain ([dependabot root -> bot base merge -> bot [dependabot skip]])
        #    is recognized as `recovered_interrupted_vet_imports_commit` and escalates unconditionally even if
        #    branch-update budget is exhausted!
        vet_skip_commit = {
            "sha": merge_head_2,
            "author": {"login": policy["app_bot_login"]},
            "committer": {"login": "web-flow"},
            "parents": [{"sha": merge_head_1}],
            "commit": {
                "message": dr.CONTROLLER_VET_COMMIT_HEADLINE,
                "committer": {"date": "2026-12-13T17:10:00Z"},
                "verification": {"verified": True},
            },
        }
        pr_int3 = _make_pr(head_sha=merge_head_2, commits=3, changed_files=2, assignees=[policy["maintainer"]])
        c_int3, _ = _make_cargo_eligible_client(pr=pr_int3, head_sha=merge_head_2)
        c_int3.pages["repos/refineid/core/pulls/10/commits"] = [
            _make_commit(sha=HEAD_SHA, parent_sha=OTHER_MAIN_SHA),
            _bot_merge(merge_head_1, HEAD_SHA, MAIN_SHA),
            vet_skip_commit,
        ]
        c_int3.pages["repos/refineid/core/pulls/10/files"] = [
            {"filename": "Cargo.lock", "status": "modified", "changes": 4, "sha": BLOB_NEW_SHA},
            {"filename": "supply-chain/imports.lock", "status": "modified", "changes": 3, "sha": "7" * 64},
        ]
        c_int3.pages["repos/refineid/core/issues/10/comments"] = []
        c_int3.json_map[f"repos/refineid/core/compare/{merge_head_1}...{merge_head_2}"] = {
            "files": [{"filename": "supply-chain/imports.lock", "status": "modified"}]
        }
        c_int3.write_handlers = {
            ("POST", "repos/refineid/core/labels"): {},
            ("POST", "repos/refineid/core/issues/10/labels"): [],
            ("POST", "repos/refineid/core/issues/10/comments"): {"id": 99},
        }
        r_int3 = dr.evaluate_pr(
            c_int3, policy, "refineid/core", pr_int3, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_int3.decision, dr.Decision.STALE, r_int3.reasons)
        self.assertIn("recovered_interrupted_vet_imports_commit", r_int3.reasons)
        o_int3 = dr.apply_decision(
            c_int3, policy, dataclasses.replace(r_int3, branch_update_commits=3), 0, set(), now_utc=NOW_UTC
        )
        self.assertEqual(o_int3.result.decision, dr.Decision.BLOCKED)
        self.assertIn("branch_update_requires_manual_rebase", o_int3.result.reasons)
        self.assertFalse(any(p.endswith("/update-branch") for _, p, _ in c_int3.writes))

        # 6. HTTP 422 / 502 / RateLimitError handling on ordinary stale PR carrying `dependency-failed`:
        #    NEVER deletes `dependency-failed` before PUT succeeds!
        r_stale_fail = dr.EvaluationResult(
            repo="refineid/core",
            pr_number=10,
            pr_url="https://github.com/refineid/core/pull/10",
            ecosystem="cargo",
            head_sha=HEAD_SHA,
            decision=dr.Decision.STALE,
            reasons=("pr_base_behind_main:old!=new",),
            next_action="Update PR branch",
            existing_labels=("dependency-failed",),
        )

        # 6a. HTTP 422 followed by concurrent head change -> UNKNOWN, reservation rolled back, no alert, no label DELETE!
        c_422_race = FakeClient(
            json_map={"repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}}},
            json_sequences={
                "repos/refineid/core/pulls/10": [
                    _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"]),
                    _make_pr(head_sha=HEAD_SHA_2, base_sha=MAIN_SHA, labels=["dependency-failed"]),
                ]
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 601},
                ("PATCH", "repos/refineid/core/issues/comments/601"): {"id": 601},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): dr.GitHubApiError("PUT", "update-branch", 422, "head mismatch"),
            },
        )
        o_422_race = dr.apply_decision(c_422_race, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_422_race.result.decision, dr.Decision.UNKNOWN)
        self.assertIn("pr_head_changed_before_update_branch", o_422_race.result.reasons)
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_422_race.writes))
        self.assertTrue(any(m == "PATCH" and p.endswith("/comments/601") and '"requests":[]' in (pl or {}).get("body", "") for m, p, pl in c_422_race.writes))

        # 6b. HTTP 422 followed by diagnostic GET timeout -> UNKNOWN (not false BLOCKED), no label DELETE!
        c_422_to = FakeClient(
            json_map={"repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}}},
            json_sequences={
                "repos/refineid/core/pulls/10": [
                    _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"]),
                    TimeoutError("timed out"),
                ]
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 602},
                ("PATCH", "repos/refineid/core/issues/comments/602"): {"id": 602},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): dr.GitHubApiError("PUT", "update-branch", 422, "unprocessable"),
            },
        )
        o_422_to = dr.apply_decision(c_422_to, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_422_to.result.decision, dr.Decision.UNKNOWN)
        self.assertIn("branch_update_diagnostic_failed:TimeoutError", o_422_to.result.reasons)
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_422_to.writes))

        # 6c. HTTP 422 followed by diagnostic GET RateLimitError -> propagates!
        c_422_rl = FakeClient(
            json_map={"repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}}},
            json_sequences={
                "repos/refineid/core/pulls/10": [
                    _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"]),
                    dr.RateLimitError("GET", "pulls/10", 429, "rate limit"),
                ]
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 603},
                ("PATCH", "repos/refineid/core/issues/comments/603"): {"id": 603},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): dr.GitHubApiError("PUT", "update-branch", 422, "unprocessable"),
            },
        )
        with self.assertRaises(dr.RateLimitError):
            dr.apply_decision(c_422_rl, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)

        # 6d. HTTP 422 confirmed merge conflict on ordinary stale PR -> BLOCKED WITHOUT deleting `dependency-failed`!
        c_422_conf = FakeClient(
            json_map={"repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}}},
            json_sequences={
                "repos/refineid/core/pulls/10": [
                    _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"], assignees=[policy["maintainer"]]),
                    _make_pr(base_sha=OTHER_MAIN_SHA, mergeable=False, labels=["dependency-failed"], assignees=[policy["maintainer"]]),
                ]
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 77},
                ("PATCH", "repos/refineid/core/issues/comments/77"): {"id": 77},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): dr.GitHubApiError("PUT", "update-branch", 422, "conflict"),
            },
        )
        o_422_conf = dr.apply_decision(c_422_conf, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_422_conf.result.decision, dr.Decision.BLOCKED)
        self.assertIn("merge_conflict", o_422_conf.result.reasons)
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_422_conf.writes))

        # 6e. Transient HTTP 502 on ordinary stale PR -> UNKNOWN, reservation rolled back, `dependency-failed` preserved!
        c_502 = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 605},
                ("PATCH", "repos/refineid/core/issues/comments/605"): {"id": 605},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): dr.GitHubApiError(
                    "PUT", "update-branch", 502, "Bad Gateway"
                ),
            },
        )
        o_502 = dr.apply_decision(c_502, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_502.result.decision, dr.Decision.UNKNOWN)
        self.assertIn("branch_update_error:HTTP_502", o_502.result.reasons)
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_502.writes))
        self.assertTrue(any(m == "PATCH" and p.endswith("/comments/605") and '"requests":[]' in (pl or {}).get("body", "") for m, p, pl in c_502.writes))

        # 6g. Rate-limited PUT rolls back the reservation best-effort, preserves `dependency-failed`, and re-raises!
        c_rl_put = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 607},
                ("PATCH", "repos/refineid/core/issues/comments/607"): {"id": 607},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): dr.RateLimitError(
                    "PUT", "update-branch", 429, "rate limited"
                ),
            },
        )
        with self.assertRaises(dr.RateLimitError):
            dr.apply_decision(c_rl_put, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)
        self.assertFalse(any(m == "DELETE" for m, _, _ in c_rl_put.writes))
        self.assertTrue(any(m == "PATCH" and p.endswith("/comments/607") and '"requests":[]' in (pl or {}).get("body", "") for m, p, pl in c_rl_put.writes))

        # 6f. Accepted PUT followed by label-sync error STILL has durable reservation already persisted!
        c_lbl_err = FakeClient(
            json_map={
                "repos/refineid/core/pulls/10": _make_pr(base_sha=OTHER_MAIN_SHA, labels=["dependency-failed"]),
                "repos/refineid/core/git/ref/heads/main": {"object": {"sha": MAIN_SHA}},
            },
            pages={"repos/refineid/core/issues/10/comments": []},
            write_handlers={
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 606},
                ("PUT", "repos/refineid/core/pulls/10/update-branch"): {"message": "Updating"},
                ("DELETE", "repos/refineid/core/issues/10/labels/dependency-failed"): dr.GitHubApiError(
                    "DELETE", "labels", 500, "boom"
                ),
            },
        )
        with self.assertRaises(dr.GitHubApiError):
            dr.apply_decision(c_lbl_err, policy, r_stale_fail, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(c_lbl_err.writes[0][0], "POST")
        self.assertIn('"mode":"update-branch"', (c_lbl_err.writes[0][2] or {}).get("body", ""))
        self.assertEqual(c_lbl_err.writes[1][0], "PUT")

    def test_vet_upstream_quality_triage_needs_local_vet_vs_active_wait(self) -> None:
        policy = _make_test_policy()

        def _make_triage_client(
            extra_vet_steps: list[dict[str, Any]],
            *,
            extra_check_steps: list[dict[str, Any]] | None = None,
            labels: list[str] | None = None,
        ) -> tuple[FakeClient, dict[str, Any]]:
            pr = _make_pr(
                labels=labels if labels is not None else ["waiting-for-vet"],
                assignees=[policy["maintainer"]],
            )
            c, _ = _make_cargo_eligible_client(pr=pr)
            jobs_key = ("repos/refineid/core/actions/runs/9001/attempts/1/jobs", "jobs")
            c.envelopes[jobs_key] = [
                {
                    "name": "verify-cargo",
                    "conclusion": "success",
                    "steps": [
                        {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "success"},
                        *(extra_check_steps or []),
                    ],
                },
                {
                    "name": "verify-vet",
                    "conclusion": "success",
                    "steps": [
                        {"name": f"Verify Dependabot pull request on {MERGE_SHA}", "conclusion": "skipped"},
                        *extra_vet_steps,
                    ],
                },
            ]
            c.pages["repos/refineid/core/issues/10/comments"] = []
            c.write_handlers = {
                ("POST", "repos/refineid/core/labels"): {},
                ("POST", "repos/refineid/core/issues/10/labels"): [],
                ("DELETE", "repos/refineid/core/issues/10/labels/waiting-for-vet"): None,
                ("POST", "repos/refineid/core/issues/10/comments"): {"id": 801},
            }
            return c, pr

        # 1. `verify-vet` emits succeeded `needs-local-vet` step -> REVIEW with `needs-local-vet` label
        #    (replaces `waiting-for-vet`, posts one actionable alert, NEVER ELIGIBLE)!
        detail = "trybuild@1.0.128:never, walkdir@3.1.1:stale:2.3.3"
        c_nlv, pr_nlv = _make_triage_client([
            {"name": f"Cargo-vet upstream coverage: needs-local-vet ({detail})", "conclusion": "success"},
        ])
        r_nlv = dr.evaluate_pr(
            c_nlv, policy, "refineid/core", pr_nlv, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_nlv.decision, dr.Decision.REVIEW, r_nlv.reasons)
        self.assertIn(f"needs_local_vet:{detail}", r_nlv.reasons)
        self.assertNotIn("waiting_for_vet", r_nlv.reasons)
        o_nlv = dr.apply_decision(c_nlv, policy, r_nlv, 0, set(), now_utc=NOW_UTC)
        self.assertEqual(o_nlv.result.applied_action, "alerted maintainer")
        self.assertIn(("DELETE", "repos/refineid/core/issues/10/labels/waiting-for-vet"), [(m, p) for m, p, _ in c_nlv.writes])
        self.assertIn(("POST", "repos/refineid/core/issues/10/labels", {"labels": ["needs-local-vet"]}), c_nlv.writes)
        comment_body = [p["body"] for m, path, p in c_nlv.writes if m == "POST" and path.endswith("/comments")][0]
        self.assertIn("no or stale audits", comment_body)
        self.assertIn(detail, comment_body)

        # 2. Skipped `needs-local-vet` step (active upstream crate like getrandom/socket2) -> silent WAITING!
        c_act, pr_act = _make_triage_client([
            {"name": "Cargo-vet upstream coverage: needs-local-vet ()", "conclusion": "skipped"},
        ])
        r_act = dr.evaluate_pr(
            c_act, policy, "refineid/core", pr_act, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
            now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
        )
        self.assertEqual(r_act.decision, dr.Decision.WAITING, r_act.reasons)
        self.assertIn("waiting_for_vet", r_act.reasons)

        # 3. Spoofed step on non-verify-vet job OR malformed detail -> ignored cleanly (falls back to WAITING)!
        for bad_case, vet_steps, check_steps in [
            (
                "non-vet job spoof",
                [],
                [{"name": f"Cargo-vet upstream coverage: needs-local-vet ({detail})", "conclusion": "success"}],
            ),
            (
                "disallowed characters",
                [{"name": "Cargo-vet upstream coverage: needs-local-vet (bad`cmd`$())", "conclusion": "success"}],
                [],
            ),
            (
                "oversized detail",
                [{"name": f"Cargo-vet upstream coverage: needs-local-vet ({'a' * 181})", "conclusion": "success"}],
                [],
            ),
        ]:
            with self.subTest(case=bad_case):
                c_ign, pr_ign = _make_triage_client(vet_steps, extra_check_steps=check_steps)
                r_ign = dr.evaluate_pr(
                    c_ign, policy, "refineid/core", pr_ign, MAIN_SHA, {".github/workflows/dependabot-verify.yml": 101},
                    now_utc=NOW_UTC, mergeable_retry_delay_s=0.0,
                )
                self.assertEqual(r_ign.decision, dr.Decision.WAITING, f"{bad_case}: {r_ign.reasons}")
                self.assertIn("waiting_for_vet", r_ign.reasons)


if __name__ == "__main__":
    unittest.main()
