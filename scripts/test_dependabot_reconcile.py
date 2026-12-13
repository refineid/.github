#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit and denial tests for the central Dependabot reconciliation controller."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from dependabot_reconcile import (
    Decision,
    build_clean_squash_message,
    evaluate_pr,
    parse_dependabot_metadata,
    reconcile_all,
    render_markdown_summary,
    verify_workflow_uses_only_change,
)

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "dependabot-policy.json"
BOT_ID = 49699333
MAIN_SHA = "a" * 64
NEW_MAIN_SHA = "b" * 64
HEAD_SHA = "c" * 64
MERGE_SHA = "d" * 64
WF_ID = 7001

CRATES_SRC = "registry+https://github.com/rust-lang/crates.io-index"


def _cargo_lock(pkgs: list[tuple[str, str, str | None]]) -> str:
    blocks = ["version = 4\n"]
    for name, version, source in pkgs:
        lines = ["[[package]]", f'name = "{name}"', f'version = "{version}"']
        if source is not None:
            lines.append(f'source = "{source}"')
        blocks.append("\n".join(lines) + "\n")
    return "\n".join(blocks)


class FakeGitHubClient:
    def __init__(self) -> None:
        self.json_routes: dict[str, Any] = {}
        self.json_sequences: dict[str, list[Any]] = {}
        self.page_routes: dict[str, list[Any]] = {}
        self.blobs: dict[tuple[str, str, str], str] = {}

    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any:
        if path in self.json_sequences and self.json_sequences[path]:
            item = self.json_sequences[path].pop(0)
            if isinstance(item, Exception):
                raise item
            return copy.deepcopy(item)
        if path not in self.json_routes:
            raise KeyError(f"Unmocked GET {path}")
        val = self.json_routes[path]
        if isinstance(val, Exception):
            raise val
        return copy.deepcopy(val)

    def paginate(self, path: str, max_pages: int = 5) -> list[Any]:
        if path not in self.page_routes:
            raise KeyError(f"Unmocked paginate {path}")
        return copy.deepcopy(self.page_routes[path])

    def get_blob_text(self, repo: str, ref: str, file_path: str) -> str:
        return self.blobs[(repo, ref, file_path)]


def _commit_msg(
    name: str = "indexmap",
    version: str = "2.15.1",
    update_type: str = "version-update:semver-patch",
) -> str:
    return (
        f"Bump {name} from 2.15.0 to {version}\n\n"
        "---\n"
        "updated-dependencies:\n"
        f"- dependency-name: {name}\n"
        f"  dependency-version: '{version}'\n"
        "  dependency-type: direct:production\n"
        f"  update-type: {update_type}\n"
        "...\n\n"
        "Signed-off-by: dependabot[bot] <support@github.com>\n"
    )


def _healthy_fixture(
    repo: str = "refineid/core",
    branch: str = "dependabot/cargo/indexmap-2.15.1",
    filename: str = "Cargo.lock",
    job_name: str = "verify-cargo",
    step_name: str = f"Verify Dependabot pull request on {MERGE_SHA}",
    commit_msg: str | None = None,
    dep_name: str = "indexmap",
    old_ver: str = "2.15.0",
    new_ver: str = "2.15.1",
) -> tuple[FakeGitHubClient, dict[str, Any], dict[str, Any]]:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    client = FakeGitHubClient()
    pr = {
        "number": 42,
        "html_url": f"https://github.com/{repo}/pull/42",
        "state": "open",
        "draft": False,
        "mergeable": True,
        "commits": 1,
        "changed_files": 1,
        "labels": [],
        "user": {"id": BOT_ID, "login": "dependabot[bot]"},
        "base": {"ref": "main", "sha": MAIN_SHA},
        "head": {"ref": branch, "sha": HEAD_SHA, "repo": {"full_name": repo}},
    }
    client.json_routes[f"repos/{repo}/git/ref/heads/main"] = {"object": {"sha": MAIN_SHA}}
    client.json_routes[f"repos/{repo}/pulls/42"] = pr
    client.page_routes[f"repos/{repo}/pulls/42/commits"] = [
        {
            "sha": HEAD_SHA,
            "author": {"id": BOT_ID, "login": "dependabot[bot]"},
            "committer": {"login": "web-flow"},
            "parents": [{"sha": MAIN_SHA}],
            "commit": {
                "message": commit_msg if commit_msg is not None else _commit_msg(dep_name, new_ver),
                "verification": {"verified": True},
            },
        }
    ]
    client.page_routes[f"repos/{repo}/pulls/42/files"] = [
        {"filename": filename, "status": "modified", "changes": 4}
    ]
    if filename.endswith("Cargo.lock"):
        client.blobs[(repo, MAIN_SHA, filename)] = _cargo_lock([(dep_name, old_ver, CRATES_SRC)])
        client.blobs[(repo, HEAD_SHA, filename)] = _cargo_lock([(dep_name, new_ver, CRATES_SRC)])
    client.json_routes[
        f"repos/{repo}/actions/workflows/{WF_ID}/runs?event=pull_request&head_sha={HEAD_SHA}&per_page=20"
    ] = {
        "workflow_runs": [
            {
                "id": 900,
                "run_number": 10,
                "run_attempt": 1,
                "event": "pull_request",
                "status": "completed",
                "conclusion": "success",
                "head_branch": branch,
                "head_sha": HEAD_SHA,
                "head_repository": {"full_name": repo},
                "html_url": f"https://github.com/{repo}/actions/runs/900",
            }
        ]
    }
    client.json_routes[f"repos/{repo}/actions/runs/900/attempts/1/jobs?per_page=100"] = {
        "jobs": [
            {
                "name": job_name,
                "conclusion": "success",
                "steps": [{"name": step_name, "conclusion": "success"}],
            }
        ]
    }
    client.json_routes[f"repos/{repo}/git/commits/{MERGE_SHA}"] = {
        "sha": MERGE_SHA,
        "parents": [{"sha": MAIN_SHA}, {"sha": HEAD_SHA}],
    }
    return client, policy, pr


class DependabotReconcileTests(unittest.TestCase):
    def test_eligible_sha256_lockfile_patch(self) -> None:
        client, policy, pr = _healthy_fixture()
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.ELIGIBLE)
        self.assertEqual(res.reasons, ())

    def test_denies_stale_pr_base_sha_mismatch(self) -> None:
        client, policy, pr = _healthy_fixture()
        pr["base"]["sha"] = NEW_MAIN_SHA
        client.blobs[("refineid/core", NEW_MAIN_SHA, "Cargo.lock")] = _cargo_lock(
            [("indexmap", "2.15.0", CRATES_SRC)]
        )
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.STALE)
        self.assertTrue(any(r.startswith("pr_base_behind_main:") for r in res.reasons))

    def test_denies_main_advancing_during_evaluation(self) -> None:
        client, policy, pr = _healthy_fixture()
        client.json_routes["repos/refineid/core/git/ref/heads/main"] = {
            "object": {"sha": NEW_MAIN_SHA}
        }
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.STALE)
        self.assertIn("main_advanced_during_evaluation", res.reasons)

    def test_denies_fork_with_same_branch_name(self) -> None:
        client, policy, pr = _healthy_fixture()
        pr["head"]["repo"]["full_name"] = "attacker/core"
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.INELIGIBLE)
        self.assertIn("fork_or_mismatched_head_repo", res.reasons)

    def test_denies_human_commit_on_bot_branch(self) -> None:
        client, policy, pr = _healthy_fixture()
        pr["commits"] = 2
        client.page_routes["repos/refineid/core/pulls/42/commits"].append(
            {
                "sha": HEAD_SHA,
                "author": {"id": 99999, "login": "someone"},
                "committer": {"login": "someone"},
                "parents": [{"sha": "e" * 64}],
                "commit": {"message": "sneaky", "verification": {"verified": True}},
            }
        )
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.REVIEW)
        self.assertIn("commit_1_untrusted_author:someone", res.reasons)

    def test_denies_unverified_signature(self) -> None:
        client, policy, pr = _healthy_fixture()
        client.page_routes["repos/refineid/core/pulls/42/commits"][0]["commit"]["verification"]["verified"] = False
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.REVIEW)
        self.assertIn("commit_0_unverified_signature", res.reasons)

    def test_holds_case_insensitive_human_labels(self) -> None:
        for label in ("Hold", "DO-NOT-MERGE", "Manual-Review"):
            client, policy, pr = _healthy_fixture()
            pr["labels"] = [{"name": label}]
            res = evaluate_pr(
                client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
            )
            self.assertEqual(res.decision, Decision.REVIEW, label)

    def test_detects_stale_base(self) -> None:
        client, policy, pr = _healthy_fixture()
        res = evaluate_pr(
            client, policy, "refineid/core", pr, NEW_MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.STALE)

    def test_newer_pending_run_beats_older_passing_run(self) -> None:
        client, policy, pr = _healthy_fixture()
        runs_key = f"repos/refineid/core/actions/workflows/{WF_ID}/runs?event=pull_request&head_sha={HEAD_SHA}&per_page=20"
        client.json_routes[runs_key]["workflow_runs"].append(
            {
                "id": 901,
                "run_number": 11,
                "run_attempt": 1,
                "event": "pull_request",
                "status": "in_progress",
                "conclusion": None,
                "head_branch": pr["head"]["ref"],
                "head_sha": HEAD_SHA,
                "head_repository": {"full_name": "refineid/core"},
                "html_url": "https://github.com/refineid/core/actions/runs/901",
            }
        )
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.WAITING)
        self.assertIn("verifier_run_pending:in_progress", res.reasons)

    def test_android_pr6_with_null_mergeable_still_reports_blocked_and_link(self) -> None:
        msg = _commit_msg("org.bouncycastle:bcprov-jdk18on", "1.87", "version-update:semver-minor")
        client, policy, pr = _healthy_fixture(
            repo="refineid/android",
            branch="dependabot/gradle/bouncycastle-1.87",
            filename="build.gradle.kts",
            job_name="check",
            step_name=f"Run the full quality floor on {MERGE_SHA}",
            commit_msg=msg,
        )
        pr["mergeable"] = None
        runs_key = f"repos/refineid/android/actions/workflows/{WF_ID}/runs?event=pull_request&head_sha={HEAD_SHA}&per_page=20"
        client.json_routes[runs_key]["workflow_runs"][0]["conclusion"] = "failure"
        res = evaluate_pr(
            client, policy, "refineid/android", pr, NEW_MAIN_SHA, {".github/workflows/check.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.BLOCKED)
        self.assertIn("verifier_run_failure", res.reasons)
        self.assertIn("mergeable_state_unknown", res.reasons)
        self.assertIn("file_outside_allowlist:build.gradle.kts", res.reasons)
        md = render_markdown_summary("0" * 64, "dry-run", [res])
        self.assertIn("[failed run](https://github.com/refineid/android/actions/runs/900)", md)

    def test_holds_strict_semver_prereleases_zero_major_and_major(self) -> None:
        for version, utype, expected_prefix in [
            ("0.9.7", "version-update:semver-patch", "zero_major_version:"),
            ("2.0.0-rc.1", "version-update:semver-patch", "prerelease_version:"),
            ("1.2.3-1", "version-update:semver-patch", "prerelease_version:"),
            ("1.2.3-M1", "version-update:semver-patch", "prerelease_version:"),
            ("3.0.0", "version-update:semver-major", "major_update:"),
        ]:
            client, policy, pr = _healthy_fixture(
                dep_name="foo",
                old_ver="1.0.0",
                new_ver=version,
                commit_msg=_commit_msg("foo", version, utype),
            )
            res = evaluate_pr(
                client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
            )
            self.assertEqual(res.decision, Decision.REVIEW, (version, res.reasons))
            self.assertTrue(any(r.startswith(expected_prefix) for r in res.reasons), res.reasons)

    def test_holds_production_crypto_crates_and_transitive_lock_changes(self) -> None:
        for crate in ("curve25519-dalek", "aws-lc-rs", "aes-gcm", "chacha20poly1305", "bp384"):
            client, policy, pr = _healthy_fixture(
                dep_name=crate,
                old_ver="5.1.0",
                new_ver="5.1.1",
                commit_msg=_commit_msg(crate, "5.1.1", "version-update:semver-patch"),
            )
            res = evaluate_pr(
                client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
            )
            self.assertEqual(res.decision, Decision.REVIEW, crate)
            self.assertIn(f"sensitive_package:{crate}", res.reasons)

        # Hidden transitive crypto bump inside an innocent-looking indexmap patch must be held!
        client, policy, pr = _healthy_fixture()
        client.blobs[("refineid/core", MAIN_SHA, "Cargo.lock")] = _cargo_lock(
            [("indexmap", "2.15.0", CRATES_SRC), ("curve25519-dalek", "5.1.0", CRATES_SRC)]
        )
        client.blobs[("refineid/core", HEAD_SHA, "Cargo.lock")] = _cargo_lock(
            [("indexmap", "2.15.1", CRATES_SRC), ("curve25519-dalek", "5.1.1", CRATES_SRC)]
        )
        res = evaluate_pr(
            client, policy, "refineid/core", pr, MAIN_SHA, {".github/workflows/dependabot-verify.yml": WF_ID}
        )
        self.assertEqual(res.decision, Decision.REVIEW)
        self.assertTrue(any("cargo_lock_sensitive_package_changed:curve25519-dalek" in r for r in res.reasons))
        self.assertTrue(any("cargo_lock_undeclared_transitive_change:curve25519-dalek" in r for r in res.reasons))

    def test_reconcile_all_isolates_repo_api_failure(self) -> None:
        client, policy, pr = _healthy_fixture(repo="refineid/core")
        policy["repositories"] = {
            "refineid/core": policy["repositories"]["refineid/core"],
            "refineid/unix": policy["repositories"]["refineid/unix"],
        }
        client.json_routes["repos/refineid/core/actions/workflows?per_page=100"] = {
            "workflows": [{"id": WF_ID, "path": ".github/workflows/dependabot-verify.yml", "state": "active"}]
        }
        client.page_routes["repos/refineid/core/pulls?state=open&base=main"] = [pr]
        client.json_routes["repos/refineid/unix/git/ref/heads/main"] = RuntimeError("API 502")

        results, errors = reconcile_all(client, policy)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].decision, Decision.ELIGIBLE)
        self.assertEqual(results[1].decision, Decision.UNKNOWN)
        self.assertEqual(len(errors), 1)

    def test_workflow_structural_verifier_rejects_env_and_with_uses(self) -> None:
        old_wf = (
            "name: demo\n"
            "on: [workflow_dispatch]\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ubuntu-latest\n"
            "    env:\n"
            "      uses: actions/checkout@1111111111111111111111111111111111111111\n"
            "    steps:\n"
            "      - uses: actions/checkout@1111111111111111111111111111111111111111 # v7.0.0\n"
            "        with:\n"
            "          uses: actions/checkout@1111111111111111111111111111111111111111\n"
        )
        good_wf = old_wf.replace(
            "- uses: actions/checkout@1111111111111111111111111111111111111111 # v7.0.0",
            "- uses: actions/checkout@2222222222222222222222222222222222222222 # v7.0.1",
        )
        ok, reason = verify_workflow_uses_only_change(old_wf, good_wf)
        self.assertTrue(ok, reason)

        # Changing env.uses or with.uses MUST be rejected!
        env_spoof = old_wf.replace(
            "      uses: actions/checkout@1111111111111111111111111111111111111111\n",
            "      uses: actions/checkout@2222222222222222222222222222222222222222\n",
        )
        self.assertFalse(verify_workflow_uses_only_change(old_wf, env_spoof)[0])

        with_spoof = old_wf.replace(
            "          uses: actions/checkout@1111111111111111111111111111111111111111\n",
            "          uses: actions/checkout@2222222222222222222222222222222222222222\n",
        )
        self.assertFalse(verify_workflow_uses_only_change(old_wf, with_spoof)[0])

        # Duplicate keys and YAML aliases must be rejected!
        self.assertFalse(verify_workflow_uses_only_change(old_wf, good_wf + "name: dup\n")[0])
        self.assertFalse(verify_workflow_uses_only_change(old_wf, "name: d\nx: &a\n  k: v\ny: *a\n")[0])

    def test_clean_squash_message_strips_trailers(self) -> None:
        deps, err = parse_dependabot_metadata(_commit_msg())
        self.assertIsNone(err)
        assert deps is not None
        title, body = build_clean_squash_message(42, "cargo", deps)
        self.assertEqual(title, "Bump indexmap to 2.15.1 (#42)")
        self.assertNotIn("Signed-off-by:", body)
        self.assertNotIn("Co-authored-by:", body)


if __name__ == "__main__":
    unittest.main()
