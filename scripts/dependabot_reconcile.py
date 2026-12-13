#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Central read-only Dependabot reconciliation and decision controller.

Evaluates open Dependabot pull requests across configured RefineID repositories
using GitHub API metadata and raw blobs as data only (never checking out PR
code or executing PR scripts). Emits a deterministic decision and full combined
reason set for every candidate PR so no failure is hidden behind a policy hold.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import enum
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Protocol

try:
    import yaml as _yaml
except ModuleNotFoundError:
    _yaml = None  # type: ignore[assignment]

SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
EXTERNAL_ACTION_RE = re.compile(
    r"^(?P<ref>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?)@(?P<sha>[0-9a-f]{40}|[0-9a-f]{64})$"
)
USES_LINE_RE = re.compile(
    r"^(?P<prefix>\s*(?:-\s*)?uses:\s*)(?P<quote>['\"]?)(?P<target>[^\s#'\"]+)(?P=quote)(?P<comment>\s*(?:#.*)?)$"
)
MAIN_POLICY_FORBIDDEN_MSG_RE = re.compile(
    r"(?mi)^(Co-authored-by|Signed-off-by|Reviewed-by|Acked-by|Tested-by|Reported-by):|Generated with \[Claude Code\]"
)
CI_SKIP_RE = re.compile(r"(?i)\[(?:skip ci|ci skip|no ci|skip actions|actions skip)\]")
# Strict stable SemVer (no prerelease `-...` or build `+...` suffixes).
STABLE_SEMVER_RE = re.compile(r"^v?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)(?:\.(?P<patch>0|[1-9]\d*))?$")
HUMAN_HOLD_LABELS = frozenset({"do-not-merge", "hold", "manual-review"})
DEPENDABOT_YAML_START_RE = re.compile(r"(?m)^---\s*\nupdated-dependencies:\s*\n")
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


class Decision(str, enum.Enum):
    INELIGIBLE = "Ineligible"
    UNKNOWN = "Unknown"
    BLOCKED = "Blocked"
    REVIEW = "Review"
    WAITING = "Waiting"
    STALE = "Stale"
    ELIGIBLE = "Eligible"


_RUBY_STRICT_YAML_SCRIPT = r"""
require 'psych'
require 'json'

def check_node(node)
  if node.respond_to?(:tag) && node.tag && !node.tag.start_with?('tag:yaml.org,2002:')
    raise "custom YAML tag disallowed: #{node.tag}"
  end
  case node
  when Psych::Nodes::Mapping
    seen = {}
    node.children.each_slice(2) do |k, v|
      if k.respond_to?(:value)
        raise "duplicate YAML key: #{k.value}" if seen.key?(k.value)
        seen[k.value] = true
      end
      check_node(k)
      check_node(v)
    end
  when Psych::Nodes::Sequence
    node.children.each { |c| check_node(c) }
  when Psych::Nodes::Alias
    raise 'YAML aliases are disallowed'
  end
end

text = STDIN.read
stream = Psych.parse_stream(text)
raise "expected 1 YAML document, found #{stream.children.length}" unless stream.children.length == 1
check_node(stream.children[0].root)
data = Psych.safe_load(text, permitted_classes: [], permitted_symbols: [], aliases: false)
puts JSON.generate(data)
"""


def _compose_no_alias(orig: Any) -> Any:
    def wrapper(self: Any, parent: Any, index: Any) -> Any:
        assert _yaml is not None
        if self.check_event(_yaml.AliasEvent):
            raise ValueError("YAML aliases are disallowed")
        return orig(self, parent, index)

    return wrapper


def _strict_yaml_load_pyyaml(text: str) -> Any:
    assert _yaml is not None

    class UniqueKeySafeLoader(_yaml.SafeLoader):
        pass

    def _construct_unique_mapping(
        loader: Any, node: Any, deep: bool = False
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise _yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeySafeLoader.add_constructor(
        _yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
    )
    UniqueKeySafeLoader.compose_node = _compose_no_alias(UniqueKeySafeLoader.compose_node)  # type: ignore[method-assign]
    docs = list(_yaml.load_all(text, Loader=UniqueKeySafeLoader))
    if len(docs) != 1:
        raise ValueError(f"Expected exactly 1 YAML document, found {len(docs)}")
    return docs[0]


def _strict_yaml_load_ruby(text: str) -> Any:
    proc = subprocess.run(
        ["ruby", "-e", _RUBY_STRICT_YAML_SCRIPT],
        input=text,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"YAML parse error: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def strict_yaml_load(text: str) -> Any:
    """Parse a single YAML document strictly, rejecting duplicate keys, aliases, and custom tags."""
    if len(text) > 512_000:
        raise ValueError("YAML payload exceeds 512 KiB limit")
    if _yaml is not None:
        return _strict_yaml_load_pyyaml(text)
    return _strict_yaml_load_ruby(text)


def sha_regex_for_format(object_format: str) -> re.Pattern[str]:
    if object_format == "sha256":
        return SHA256_RE
    if object_format == "sha1":
        return SHA1_RE
    raise ValueError(f"Unsupported object_format: {object_format!r}")


def classify_version(
    version: str, disallow_zero_major: bool, disallow_prerelease: bool
) -> list[str]:
    """Conservatively validate a version string against SemVer 2.0.0 rules."""
    reasons: list[str] = []
    match = STABLE_SEMVER_RE.fullmatch(version)
    if not match:
        if disallow_prerelease and "-" in version:
            reasons.append("prerelease_version")
        else:
            reasons.append("unrecognized_version_format")
        return reasons
    if disallow_zero_major and int(match.group("major")) == 0:
        reasons.append("zero_major_version")
    return reasons


@dataclasses.dataclass(frozen=True)
class DependencyChange:
    name: str
    version: str
    update_type: str


def parse_dependabot_metadata(
    commit_message: str,
) -> tuple[list[DependencyChange] | None, str | None]:
    """Extract and strictly validate Dependabot's `updated-dependencies:` YAML block."""
    match = DEPENDABOT_YAML_START_RE.search(commit_message)
    if not match:
        return None, "missing_dependabot_metadata"
    tail = commit_message[match.start() :]
    end_match = re.search(r"(?m)^\.\.\.\s*$", tail)
    yaml_block = tail[: end_match.start()] if end_match else tail
    try:
        parsed = strict_yaml_load(yaml_block)
    except Exception as exc:
        return None, f"malformed_dependabot_metadata:{type(exc).__name__}"
    if not isinstance(parsed, dict):
        return None, "malformed_dependabot_metadata:not_mapping"
    deps = parsed.get("updated-dependencies")
    if not isinstance(deps, list) or not deps:
        return None, "malformed_dependabot_metadata:empty_dependencies"
    result: list[DependencyChange] = []
    for item in deps:
        if not isinstance(item, dict):
            return None, "malformed_dependabot_metadata:invalid_entry"
        name = item.get("dependency-name")
        version = item.get("dependency-version")
        update_type = item.get("update-type")
        if not all(isinstance(v, str) and v.strip() for v in (name, version, update_type)):
            return None, "malformed_dependabot_metadata:missing_fields"
        result.append(
            DependencyChange(
                name=str(name).strip(),
                version=str(version).strip(),
                update_type=str(update_type).strip(),
            )
        )
    return result, None


def inspect_cargo_lock_delta(
    old_text: str,
    new_text: str,
    declared_names: set[str],
    sensitive_res: list[re.Pattern[str]],
) -> list[str]:
    """Compare old and new Cargo.lock blobs as data to catch transitive/sensitive/source changes."""
    reasons: list[str] = []
    try:
        old_lock = tomllib.loads(old_text)
        new_lock = tomllib.loads(new_text)
    except Exception as exc:
        return [f"cargo_lock_parse_error:{type(exc).__name__}"]

    def _pkg_map(doc: dict[str, Any]) -> dict[str, list[tuple[str, str | None]]]:
        pkgs: dict[str, list[tuple[str, str | None]]] = {}
        for pkg in doc.get("package") or []:
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                continue
            name = pkg["name"]
            version = str(pkg.get("version", ""))
            source = pkg.get("source")
            pkgs.setdefault(name, []).append((version, str(source) if source is not None else None))
        for vals in pkgs.values():
            vals.sort()
        return pkgs

    old_pkgs = _pkg_map(old_lock)
    new_pkgs = _pkg_map(new_lock)

    added = sorted(set(new_pkgs) - set(old_pkgs))
    removed = sorted(set(old_pkgs) - set(new_pkgs))
    if added:
        reasons.append(f"cargo_lock_packages_added:{','.join(added[:5])}")
    if removed:
        reasons.append(f"cargo_lock_packages_removed:{','.join(removed[:5])}")

    changed_pkgs: list[str] = []
    for name in sorted(set(old_pkgs) & set(new_pkgs)):
        if old_pkgs[name] == new_pkgs[name]:
            continue
        changed_pkgs.append(name)
        old_sources = {src for _, src in old_pkgs[name]}
        new_sources = {src for _, src in new_pkgs[name]}
        if old_sources != new_sources or any(s not in (None, CRATES_IO_SOURCE) for s in new_sources):
            reasons.append(f"cargo_lock_source_changed:{name}")
        if any(rx.search(name) for rx in sensitive_res):
            reasons.append(f"cargo_lock_sensitive_package_changed:{name}")

    undeclared = [n for n in changed_pkgs if n not in declared_names]
    if undeclared:
        reasons.append(f"cargo_lock_undeclared_transitive_change:{','.join(undeclared[:5])}")
    if not changed_pkgs and not added and not removed:
        reasons.append("cargo_lock_no_package_version_change")
    return reasons


def _normalize_actions_workflow(
    doc: dict[Any, Any], uses_out: list[tuple[str, str]]
) -> dict[Any, Any]:
    """Normalize ONLY `jobs.<job_id>.uses` and `jobs.<job_id>.steps[*].uses`.

    Leaves `env.uses`, `with.uses`, and all other mappings untouched so non-action
    fields named `uses` can never satisfy the workflow SHA-only check.
    """
    out: dict[Any, Any] = {}
    for top_k, top_v in doc.items():
        if top_k == "jobs" and isinstance(top_v, dict):
            norm_jobs: dict[Any, Any] = {}
            for job_id, job in top_v.items():
                if not isinstance(job, dict):
                    norm_jobs[job_id] = job
                    continue
                norm_job: dict[Any, Any] = {}
                for jk, jv in job.items():
                    if jk == "uses" and isinstance(jv, str):
                        uses_out.append((jv, f"jobs.{job_id}.uses"))
                        norm_job[jk] = "__USES_PLACEHOLDER__"
                    elif jk == "steps" and isinstance(jv, list):
                        norm_steps: list[Any] = []
                        for idx, step in enumerate(jv):
                            if not isinstance(step, dict):
                                norm_steps.append(step)
                                continue
                            norm_step: dict[Any, Any] = {}
                            for sk, sv in step.items():
                                if sk == "uses" and isinstance(sv, str):
                                    uses_out.append((sv, f"jobs.{job_id}.steps[{idx}].uses"))
                                    norm_step[sk] = "__USES_PLACEHOLDER__"
                                else:
                                    norm_step[sk] = sv
                            norm_steps.append(norm_step)
                        norm_job[jk] = norm_steps
                    else:
                        norm_job[jk] = jv
                norm_jobs[job_id] = norm_job
            out[top_k] = norm_jobs
        else:
            out[top_k] = top_v
    return out


def verify_workflow_uses_only_change(old_text: str, new_text: str) -> tuple[bool, str]:
    """Verify a workflow edit ONLY updates SHA-pinned `uses:` on the exact same action repos."""
    try:
        old_doc = strict_yaml_load(old_text)
        new_doc = strict_yaml_load(new_text)
    except Exception as exc:
        return False, f"invalid_workflow_yaml:{type(exc).__name__}"

    if not isinstance(old_doc, dict) or not isinstance(new_doc, dict):
        return False, "workflow_not_mapping"

    old_uses: list[tuple[str, str]] = []
    new_uses: list[tuple[str, str]] = []
    old_norm = _normalize_actions_workflow(old_doc, old_uses)
    new_norm = _normalize_actions_workflow(new_doc, new_uses)
    if old_norm != new_norm or len(old_uses) != len(new_uses):
        return False, "workflow_structure_changed"

    changed_targets: dict[str, str] = {}
    for (old_u, old_loc), (new_u, new_loc) in zip(old_uses, new_uses):
        if old_loc != new_loc:
            return False, "workflow_uses_location_changed"
        if old_u == new_u:
            continue
        m_old = EXTERNAL_ACTION_RE.fullmatch(old_u)
        m_new = EXTERNAL_ACTION_RE.fullmatch(new_u)
        if not m_old or not m_new:
            return False, "workflow_unpinned_or_local_uses_changed"
        if m_old.group("ref") != m_new.group("ref"):
            return False, f"workflow_action_repo_changed:{m_old.group('ref')}->{m_new.group('ref')}"
        changed_targets[old_u] = new_u

    if not changed_targets:
        return False, "workflow_no_uses_sha_change"

    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    if len(old_lines) != len(new_lines):
        return False, "workflow_line_count_changed"

    changed_line_count = 0
    for old_line, new_line in zip(old_lines, new_lines):
        if old_line == new_line:
            continue
        old_body = old_line.rstrip("\r\n")
        new_body = new_line.rstrip("\r\n")
        if old_line[len(old_body) :] != new_line[len(new_body) :]:
            return False, "workflow_line_ending_changed"
        mo = USES_LINE_RE.fullmatch(old_body)
        mn = USES_LINE_RE.fullmatch(new_body)
        if not mo or not mn:
            return False, "workflow_non_uses_line_changed"
        if mo.group("prefix") != mn.group("prefix") or mo.group("quote") != mn.group("quote"):
            return False, "workflow_uses_formatting_changed"
        expected_new = changed_targets.get(mo.group("target"))
        if expected_new != mn.group("target"):
            return False, "workflow_uses_target_mismatch"
        changed_line_count += 1

    if changed_line_count == 0:
        return False, "workflow_empty_change"
    return True, "ok"


def build_clean_squash_message(
    pr_number: int, ecosystem: str, deps: list[DependencyChange]
) -> tuple[str, str]:
    """Generate a deterministic, trailer-free squash title and body compliant with main-policy."""
    if len(deps) == 1:
        dep = deps[0]
        title = f"Bump {dep.name} to {dep.version} (#{pr_number})"
    else:
        title = f"Update {len(deps)} {ecosystem} dependencies (#{pr_number})"
    body_lines = [f"- {dep.name}: {dep.version} ({dep.update_type})" for dep in deps]
    body = "\n".join(body_lines)
    for text in (title, body):
        if MAIN_POLICY_FORBIDDEN_MSG_RE.search(text):
            raise ValueError("Generated squash message matched forbidden trailer pattern")
        if CI_SKIP_RE.search(text):
            raise ValueError("Generated squash message contained CI skip marker")
    return title, body


@dataclasses.dataclass(frozen=True)
class EvaluationResult:
    repo: str
    pr_number: int | None
    pr_url: str
    ecosystem: str | None
    head_sha: str
    decision: Decision
    reasons: tuple[str, ...]
    next_action: str
    failed_run_url: str | None = None


class GitHubClient(Protocol):
    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any: ...
    def paginate(self, path: str, max_pages: int = 5) -> list[Any]: ...
    def get_blob_text(self, repo: str, ref: str, file_path: str) -> str: ...


class GhCliClient:
    """Read-only GitHub API client backed by `gh api`."""

    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any:
        cmd = ["gh", "api", "--method", "GET", path]
        if params:
            for k, v in params.items():
                cmd.extend(["-f", f"{k}={v}"])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"gh api {path} failed ({proc.returncode}): {proc.stderr.strip()}")
        return json.loads(proc.stdout)

    def paginate(self, path: str, max_pages: int = 5) -> list[Any]:
        items: list[Any] = []
        sep = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            data = self.get_json(f"{path}{sep}per_page=100&page={page}")
            if not isinstance(data, list):
                raise RuntimeError(f"Expected list response for {path}, got {type(data).__name__}")
            items.extend(data)
            if len(data) < 100:
                break
        return items

    def get_blob_text(self, repo: str, ref: str, file_path: str) -> str:
        data = self.get_json(f"repos/{repo}/contents/{file_path}?ref={ref}")
        if not isinstance(data, dict) or data.get("encoding") != "base64":
            raise RuntimeError(f"Unexpected content payload for {repo}:{file_path}@{ref}")
        return base64.b64decode(data["content"]).decode("utf-8")


def _match_ecosystem(
    branch: str, ecosystems: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    for eco_name, eco_cfg in ecosystems.items():
        prefix = eco_cfg.get("branch_prefix", "")
        if prefix and branch.startswith(prefix):
            return eco_name, eco_cfg
    return None, None


def evaluate_pr(
    client: GitHubClient,
    policy: dict[str, Any],
    repo: str,
    pr: dict[str, Any],
    live_main_sha: str,
    workflow_ids_by_path: dict[str, int],
) -> EvaluationResult:
    """Evaluate one PR against all provenance, file, metadata, and CI invariants."""
    repo_cfg = policy["repositories"][repo]
    default_branch = str(repo_cfg["default_branch"])
    sha_re = sha_regex_for_format(repo_cfg["object_format"])
    pr_number = int(pr["number"])
    pr_url = str(pr.get("html_url", ""))
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    head_sha = str(head.get("sha", ""))
    base_sha = str(base.get("sha", ""))
    head_ref = str(head.get("ref", ""))
    base_ref = str(base.get("ref", ""))
    user = pr.get("user") or {}

    # 1. Basic eligibility (same-repo, open, non-draft, main branch, dependabot[bot]).
    ineligible_reasons: list[str] = []
    if pr.get("state") != "open":
        ineligible_reasons.append("pr_not_open")
    if pr.get("draft"):
        ineligible_reasons.append("pr_is_draft")
    if base_ref != default_branch:
        ineligible_reasons.append(f"wrong_base_branch:{base_ref}")
    if (head.get("repo") or {}).get("full_name") != repo:
        ineligible_reasons.append("fork_or_mismatched_head_repo")
    if user.get("id") != policy["dependabot_bot_id"] or user.get("login") != policy["dependabot_login"]:
        ineligible_reasons.append(f"non_dependabot_author:{user.get('login')}")
    eco_name, eco_cfg = _match_ecosystem(head_ref, repo_cfg["ecosystems"])
    if eco_cfg is None:
        ineligible_reasons.append(f"unconfigured_branch_prefix:{head_ref}")
    if not sha_re.fullmatch(head_sha) or not sha_re.fullmatch(live_main_sha) or not sha_re.fullmatch(base_sha):
        ineligible_reasons.append("invalid_commit_sha_format")

    if ineligible_reasons:
        return EvaluationResult(
            repo=repo,
            pr_number=pr_number,
            pr_url=pr_url,
            ecosystem=eco_name,
            head_sha=head_sha,
            decision=Decision.INELIGIBLE,
            reasons=tuple(ineligible_reasons),
            next_action="No privileged PR mutation",
        )

    assert eco_name is not None and eco_cfg is not None
    unknown_reasons: list[str] = []
    blocked_reasons: list[str] = []
    review_reasons: list[str] = []
    waiting_reasons: list[str] = []
    stale_reasons: list[str] = []
    failed_run_url: str | None = None
    sensitive_res = [re.compile(p) for p in policy["manual_review_package_patterns"]]
    declared_dep_names: set[str] = set()

    # Check whether the PR's reported base matches the live default branch.
    if base_sha != live_main_sha:
        stale_reasons.append(f"pr_base_behind_main:{base_sha[:12]}!={live_main_sha[:12]}")

    # 2. Case-insensitive human hold labels & mergeability (checked independently of CI!).
    labels = {str(lbl.get("name", "")).casefold() for lbl in pr.get("labels") or []}
    hold_labels = sorted(labels & HUMAN_HOLD_LABELS)
    if hold_labels:
        review_reasons.append(f"human_hold_label:{','.join(hold_labels)}")

    mergeable = pr.get("mergeable")
    if mergeable is None:
        unknown_reasons.append("mergeable_state_unknown")
    elif mergeable is False:
        blocked_reasons.append("merge_conflict")

    # 3. Commit provenance (full paginated check, exact count, verified bot signature).
    expected_commits = int(pr.get("commits", -1))
    commits = client.paginate(f"repos/{repo}/pulls/{pr_number}/commits")
    if expected_commits <= 0 or len(commits) != expected_commits:
        unknown_reasons.append(f"commit_count_mismatch:{len(commits)}!={expected_commits}")
    else:
        if expected_commits > int(policy["max_commits_per_pr"]):
            review_reasons.append(f"multi_commit_pr:{expected_commits}")
        for idx, c in enumerate(commits):
            c_author = c.get("author") or {}
            c_committer = c.get("committer") or {}
            c_commit = c.get("commit") or {}
            c_ver = c_commit.get("verification") or {}
            if c_author.get("id") != policy["dependabot_bot_id"] or c_author.get("login") != policy["dependabot_login"]:
                review_reasons.append(f"commit_{idx}_untrusted_author:{c_author.get('login')}")
            if c_committer.get("login") not in policy["allowed_committer_logins"]:
                review_reasons.append(f"commit_{idx}_untrusted_committer:{c_committer.get('login')}")
            if c_ver.get("verified") is not True:
                review_reasons.append(f"commit_{idx}_unverified_signature")
            parents = c.get("parents") or []
            if len(parents) != 1:
                review_reasons.append(f"commit_{idx}_not_single_parent")
        if commits[-1].get("sha") != head_sha:
            unknown_reasons.append("commit_chain_head_mismatch")

        # Parse Dependabot metadata from the bot commit message.
        first_msg = str((commits[0].get("commit") or {}).get("message", ""))
        deps, meta_err = parse_dependabot_metadata(first_msg)
        if meta_err or deps is None:
            review_reasons.append(meta_err or "missing_dependabot_metadata")
        else:
            allowed_types = set(policy["allowed_update_types"])
            for dep in deps:
                declared_dep_names.add(dep.name)
                if dep.update_type == "version-update:semver-major":
                    review_reasons.append(f"major_update:{dep.name}@{dep.version}")
                elif dep.update_type not in allowed_types:
                    review_reasons.append(f"update_type_not_allowed:{dep.name}:{dep.update_type}")
                for v_reason in classify_version(
                    dep.version,
                    disallow_zero_major=bool(policy.get("disallow_zero_major", True)),
                    disallow_prerelease=bool(policy.get("disallow_prerelease", True)),
                ):
                    review_reasons.append(f"{v_reason}:{dep.name}@{dep.version}")
                if any(rx.search(dep.name) for rx in sensitive_res):
                    review_reasons.append(f"sensitive_package:{dep.name}")

    # 4. File allowlist + lockfile/workflow blob inspection.
    expected_files = int(pr.get("changed_files", -1))
    files = client.paginate(f"repos/{repo}/pulls/{pr_number}/files")
    if expected_files <= 0 or len(files) != expected_files:
        unknown_reasons.append(f"file_count_mismatch:{len(files)}!={expected_files}")
    else:
        if expected_files > int(policy["max_files_per_pr"]):
            review_reasons.append(f"too_many_changed_files:{expected_files}")
        seen_names: set[str] = set()
        for f in files:
            fname = str(f.get("filename", ""))
            status = str(f.get("status", ""))
            if fname in seen_names:
                unknown_reasons.append(f"duplicate_file_entry:{fname}")
                continue
            seen_names.add(fname)
            if status != "modified":
                review_reasons.append(f"disallowed_file_status:{fname}:{status}")
                continue
            if int(f.get("changes", 0)) <= 0:
                review_reasons.append(f"mode_only_or_empty_change:{fname}")
                continue
            if eco_name == "github_actions":
                excluded = set(eco_cfg.get("excluded_workflow_files") or [])
                allowed_wf = set(eco_cfg.get("allowed_workflow_files") or [])
                if fname in excluded or fname not in allowed_wf:
                    review_reasons.append(f"workflow_file_requires_review:{fname}")
                else:
                    old_blob = client.get_blob_text(repo, base_sha, fname)
                    new_blob = client.get_blob_text(repo, head_sha, fname)
                    ok, wf_reason = verify_workflow_uses_only_change(old_blob, new_blob)
                    if not ok:
                        review_reasons.append(f"workflow_diff_rejected:{fname}:{wf_reason}")
            else:
                patterns = [re.compile(p) for p in eco_cfg.get("allowed_file_patterns") or []]
                if not any(rx.fullmatch(fname) for rx in patterns):
                    review_reasons.append(f"file_outside_allowlist:{fname}")
                elif eco_name == "cargo" and fname.endswith("Cargo.lock"):
                    old_blob = client.get_blob_text(repo, base_sha, fname)
                    new_blob = client.get_blob_text(repo, head_sha, fname)
                    for lock_reason in inspect_cargo_lock_delta(
                        old_blob, new_blob, declared_dep_names, sensitive_res
                    ):
                        review_reasons.append(f"{fname}:{lock_reason}")

    # 5. Independent CI verification check (always evaluated so failures are never masked!).
    wf_path = str(eco_cfg["verifier_workflow_path"])
    wf_id = workflow_ids_by_path.get(wf_path)
    checked_base_sha: str | None = None
    if wf_id is None:
        blocked_reasons.append(f"verifier_workflow_missing:{wf_path}")
    else:
        runs_resp = client.get_json(
            f"repos/{repo}/actions/workflows/{wf_id}/runs?event=pull_request&head_sha={head_sha}&per_page=20"
        )
        all_runs = [
            r
            for r in (runs_resp.get("workflow_runs") or [])
            if (r.get("head_repository") or {}).get("full_name") == repo
            and r.get("head_branch") == head_ref
            and r.get("head_sha") == head_sha
            and r.get("event") == "pull_request"
        ]
        all_runs.sort(key=lambda r: (int(r.get("run_number", 0)), int(r.get("id", 0))), reverse=True)
        if not all_runs:
            if mergeable is not False:
                waiting_reasons.append("verifier_run_not_started")
        else:
            latest = all_runs[0]
            status = str(latest.get("status", ""))
            conclusion = str(latest.get("conclusion") or "")
            run_id = int(latest["id"])
            run_attempt = int(latest.get("run_attempt", 1))
            run_url = str(latest.get("html_url", ""))
            if status != "completed":
                waiting_reasons.append(f"verifier_run_pending:{status}")
            elif conclusion != "success":
                blocked_reasons.append(f"verifier_run_{conclusion}")
                failed_run_url = run_url
            else:
                jobs_resp = client.get_json(
                    f"repos/{repo}/actions/runs/{run_id}/attempts/{run_attempt}/jobs?per_page=100"
                )
                jobs = jobs_resp.get("jobs") or []
                required_jobs = set(eco_cfg["required_jobs"])
                step_re = re.compile(eco_cfg["step_sha_pattern"])
                matched_jobs: set[str] = set()
                checked_merge_shas: set[str] = set()
                for job in jobs:
                    jname = str(job.get("name", ""))
                    if jname not in required_jobs:
                        continue
                    if job.get("conclusion") != "success":
                        blocked_reasons.append(f"required_job_not_success:{jname}:{job.get('conclusion')}")
                        failed_run_url = run_url
                        continue
                    matched_jobs.add(jname)
                    for step in job.get("steps") or []:
                        if step.get("conclusion") != "success":
                            continue
                        sm = step_re.fullmatch(str(step.get("name", "")))
                        if sm:
                            checked_merge_shas.add(sm.group("sha"))
                missing_jobs = sorted(required_jobs - matched_jobs)
                if missing_jobs:
                    blocked_reasons.append(f"missing_required_jobs:{','.join(missing_jobs)}")
                elif len(checked_merge_shas) != 1:
                    blocked_reasons.append(f"ambiguous_or_missing_checked_sha:{len(checked_merge_shas)}")
                else:
                    checked_merge_sha = next(iter(checked_merge_shas))
                    merge_commit = client.get_json(f"repos/{repo}/git/commits/{checked_merge_sha}")
                    parents = [str(p.get("sha", "")) for p in merge_commit.get("parents") or []]
                    if len(parents) != 2 or parents[1] != head_sha:
                        blocked_reasons.append("checked_merge_parents_invalid")
                    else:
                        checked_base_sha = parents[0]
                        if checked_base_sha != live_main_sha:
                            stale_reasons.append(
                                f"stale_base:{checked_base_sha[:12]}!={live_main_sha[:12]}"
                            )

    # 6. Pre-Eligible freshness confirmation: re-read PR and live default branch!
    if not (blocked_reasons or unknown_reasons or review_reasons or waiting_reasons or stale_reasons):
        fresh_ref = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
        fresh_main_sha = str((fresh_ref.get("object") or {}).get("sha", ""))
        fresh_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
        fresh_head_sha = str((fresh_pr.get("head") or {}).get("sha", ""))
        fresh_base_sha = str((fresh_pr.get("base") or {}).get("sha", ""))
        if fresh_head_sha != head_sha:
            unknown_reasons.append("pr_head_changed_during_evaluation")
        elif fresh_main_sha != live_main_sha or fresh_base_sha != fresh_main_sha or checked_base_sha != fresh_main_sha:
            stale_reasons.append("main_advanced_during_evaluation")
        elif fresh_pr.get("state") != "open" or fresh_pr.get("draft") or fresh_pr.get("mergeable") is not True:
            unknown_reasons.append("pr_state_changed_during_evaluation")

    # 7. Combine ALL observations: definite Blocked (CI failure/conflict) outranks Unknown (`mergeable: null`)!
    all_reasons = tuple(blocked_reasons + unknown_reasons + review_reasons + waiting_reasons + stale_reasons)
    if blocked_reasons:
        decision = Decision.BLOCKED
        next_action = "Report failure/conflict promptly with failing run link"
    elif unknown_reasons:
        decision = Decision.UNKNOWN
        next_action = "Retry bounded snapshot read; alert if persistent"
    elif review_reasons:
        decision = Decision.REVIEW
        next_action = "Hold for maintainer review; keep reporting CI failures"
    elif waiting_reasons:
        decision = Decision.WAITING
        next_action = "Recheck on next scheduled sweep"
    elif stale_reasons:
        decision = Decision.STALE
        next_action = "Base moved since verification; needs fresh rebase & CI"
    else:
        decision = Decision.ELIGIBLE
        next_action = "Eligible (dry-run mode: no write performed)"

    return EvaluationResult(
        repo=repo,
        pr_number=pr_number,
        pr_url=pr_url,
        ecosystem=eco_name,
        head_sha=head_sha,
        decision=decision,
        reasons=all_reasons,
        next_action=next_action,
        failed_run_url=failed_run_url,
    )


def reconcile_all(
    client: GitHubClient, policy: dict[str, Any]
) -> tuple[list[EvaluationResult], list[str]]:
    """Evaluate all repositories, isolating per-repo and per-PR errors to preserve partial results."""
    results: list[EvaluationResult] = []
    errors: list[str] = []
    for repo, repo_cfg in policy["repositories"].items():
        try:
            default_branch = repo_cfg["default_branch"]
            ref_data = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
            live_main_sha = str((ref_data.get("object") or {}).get("sha", ""))
            wf_list = client.get_json(f"repos/{repo}/actions/workflows?per_page=100")
            wf_ids = {
                str(wf["path"]): int(wf["id"])
                for wf in (wf_list.get("workflows") or [])
                if wf.get("state") == "active"
            }
            open_prs = client.paginate(f"repos/{repo}/pulls?state=open&base={default_branch}")
        except Exception as exc:
            err_msg = f"{repo}: repository API read failed ({type(exc).__name__}: {exc})"
            errors.append(err_msg)
            results.append(
                EvaluationResult(
                    repo=repo,
                    pr_number=None,
                    pr_url="",
                    ecosystem=None,
                    head_sha="",
                    decision=Decision.UNKNOWN,
                    reasons=(f"repo_api_error:{type(exc).__name__}",),
                    next_action="Inspect controller logs and GitHub API availability",
                )
            )
            continue

        for summary in open_prs:
            user = summary.get("user") or {}
            if user.get("id") != policy["dependabot_bot_id"]:
                continue
            pr_num = int(summary["number"])
            try:
                full_pr = client.get_json(f"repos/{repo}/pulls/{pr_num}")
                results.append(
                    evaluate_pr(client, policy, repo, full_pr, live_main_sha, wf_ids)
                )
            except Exception as exc:
                err_msg = f"{repo}#{pr_num}: PR evaluation failed ({type(exc).__name__}: {exc})"
                errors.append(err_msg)
                results.append(
                    EvaluationResult(
                        repo=repo,
                        pr_number=pr_num,
                        pr_url=str(summary.get("html_url", "")),
                        ecosystem=None,
                        head_sha=str((summary.get("head") or {}).get("sha", "")),
                        decision=Decision.UNKNOWN,
                        reasons=(f"pr_evaluation_error:{type(exc).__name__}",),
                        next_action="Inspect controller logs and retry on next sweep",
                    )
                )
    return results, errors


def _md_escape(text: str) -> str:
    """Escape Markdown table separators and backticks."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("\n", " ")


def render_markdown_summary(
    policy_digest: str,
    mode: str,
    results: list[EvaluationResult],
    errors: list[str] | None = None,
) -> str:
    err_list = errors or []
    lines = [
        "## Dependabot Reconciliation Summary",
        "",
        f"- Mode: `{_md_escape(mode)}`",
        f"- Policy SHA-256: `{policy_digest[:16]}`",
        f"- Records evaluated: `{len(results)}`",
        f"- Controller errors: `{len(err_list)}`",
        "",
    ]
    if not results:
        lines.append("No open Dependabot pull requests across configured repositories.")
        return "\n".join(lines) + "\n"
    lines.extend(
        [
            "| Repository | PR | Ecosystem | Decision | Reasons | Evidence / Next action |",
            "|---|---|---|---|---|---|",
        ]
    )
    for r in results:
        reasons = _md_escape(", ".join(r.reasons) if r.reasons else "all proofs passed")
        if r.pr_number is None:
            pr_cell = "-"
        elif r.pr_url:
            pr_cell = f"[#{r.pr_number}]({r.pr_url})"
        else:
            pr_cell = f"#{r.pr_number}"
        action = _md_escape(r.next_action)
        if r.failed_run_url:
            action = f"[failed run]({r.failed_run_url}) — {action}"
        lines.append(
            f"| `{_md_escape(r.repo)}` | {pr_cell} | `{_md_escape(r.ecosystem or '-')}` "
            f"| **{r.decision.value}** | `{reasons}` | {action} |"
        )
    if err_list:
        lines.extend(["", "### Controller errors", ""])
        for err in err_list:
            lines.append(f"- `{_md_escape(err)}`")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Dependabot PRs across RefineID repos.")
    parser.add_argument(
        "--policy",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "policy" / "dependabot-policy.json",
    )
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    raw_policy = args.policy.read_bytes()
    policy_digest = hashlib.sha256(raw_policy).hexdigest()
    policy = json.loads(raw_policy.decode("utf-8"))
    mode = str(policy.get("mode", "dry-run"))
    if mode != "dry-run":
        raise SystemExit(f"Refusing non-dry-run mode {mode!r} in read-only controller.")

    client = GhCliClient()
    results, errors = reconcile_all(client, policy)
    summary = render_markdown_summary(policy_digest, mode, results, errors)
    print(summary)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(summary)

    if args.json_out:
        payload = {"results": [dataclasses.asdict(r) for r in results], "errors": errors}
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
