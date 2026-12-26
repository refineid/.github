#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Central Dependabot reconciliation, triage, and guarded auto-merge controller.

Evaluates open Dependabot pull requests across configured RefineID repositories
using GitHub API metadata and Git tree/blob objects as data only (never checking
out PR code or executing PR scripts). In dry-run mode (default) it performs zero
write calls; with `--apply` and `mode: enforce` it performs guarded squash merges
(at most one per repo per sweep), bounded `@dependabot rebase` nudges on stale
PRs, and deduplicated maintainer alerts on failures, conflicts, and review holds.
"""

from __future__ import annotations

import argparse
import base64
import collections
import dataclasses
import datetime as dt
import enum
import hashlib
import http.client
import io
import json
import os
import re
import stat
import subprocess
import sys
import time
import tomllib
import zipfile
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen
import xml.etree.ElementTree as ET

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
COMMENT_TAG_RE = re.compile(r"#\s*(?P<tag>v?(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){1,2}(?:[-+][0-9A-Za-z.-]+)?)\b")
MAIN_POLICY_FORBIDDEN_MSG_RE = re.compile(
    r"(?mi)^(Co-authored-by|Signed-off-by|Reviewed-by|Acked-by|Tested-by|Reported-by):|Generated with \[Claude Code\]"
)
CI_SKIP_RE = re.compile(r"(?i)\[(?:skip ci|ci skip|no ci|skip actions|actions skip)\]")
STRICT_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)$"
)
ACTIONS_SEMVER_RE = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)(?:\.(?P<patch>0|[1-9]\d*))?$"
)
EXPRESSION_RE = re.compile(r"\$\{\{(?P<expr>.*?)\}\}", re.DOTALL)
SECRETS_TOKEN_RE = re.compile(r"(?i)\bsecrets\b")
MATRIX_RUNNER_RE = re.compile(r"^\$\{\{\s*matrix\.(?P<key>[A-Za-z0-9_-]+)\s*\}\}$")
APPROVED_HOSTED_RUNNERS = frozenset({
    "ubuntu-latest",
    "ubuntu-24.04",
    "ubuntu-24.04-arm",
    "ubuntu-22.04",
    "ubuntu-22.04-arm",
    "windows-latest",
    "windows-2025",
    "windows-2022",
    "macos-latest",
    "macos-26",
    "macos-15",
    "macos-15-intel",
    "macos-14",
})
SAFE_WORKFLOW_TRIGGERS = frozenset({"push", "pull_request", "workflow_dispatch", "schedule"})
SAFE_PERMISSION_VALUES = frozenset({"read", "none"})
ALLOWED_WORKFLOW_WRITE_PERMISSIONS = frozenset({"security-events"})
HUMAN_HOLD_LABELS = frozenset({"do-not-merge", "hold", "manual-review"})
DEPENDABOT_YAML_START_RE = re.compile(r"(?m)^---\s*\nupdated-dependencies:\s*\n")
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
CRATES_IO_API_BASE = "https://crates.io/api/v1/crates"
CRATES_IO_USER_AGENT = "refineid-dependabot-controller/1.0 (+https://github.com/refineid/.github)"
CRATE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
CRATE_VER_RE = re.compile(r"^[0-9A-Za-z._+-]{1,64}$")
MAVEN_PROP_REF_RE = re.compile(r"^\$\{([A-Za-z0-9_.-]+)\}$")
MAVEN_ANY_PROP_RE = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")
MAVEN_POM_NS = "{http://maven.apache.org/POM/4.0.0}"
XML_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
MAVEN_SINGLE_TAG_LINE_RE = re.compile(
    r"^(?P<lead>\s*)<(?P<tag>(?:[A-Za-z0-9_.-]+:)?[A-Za-z0-9_.-]+)>(?P<val>[^<>&]+)</(?P=tag)>(?P<trail>\s*)$"
)
VALID_ECOSYSTEMS = frozenset({"cargo", "gradle", "maven", "github_actions"})
REBASE_STATE_PREFIX = "<!-- refineid-automerge-rebase-state:"
REBASE_STATE_RE = re.compile(r"<!-- refineid-automerge-rebase-state:(\{.*?\}) -->", re.DOTALL)
STATUS_MARKER_PREFIX = "<!-- refineid-automerge-status:"
STATUS_MARKER_RE = re.compile(
    r"<!-- refineid-automerge-status:head=(?P<head>[0-9a-f]{40,64}):decision=(?P<decision>[A-Za-z]+)"
    r"(?::(?P<kind>key|reasons)=(?P<digest>[0-9a-f]{12}))?"
    r"(?::deps=(?P<deps>[0-9a-f]{12}))? -->"
)
SETUP_FAILURE_STEP_NAMES: frozenset[str] = frozenset(
    {
        "Set up job",
        "Check out pull request",
        "Check out refineid-android",
        "Set up JDK",
        "Set up JDK for the EU DSS validation gate",
        "Set up Gradle",
        "Cache EU DSS validator jars",
        "Cache Android NDK",
        "Restore cached Android NDK (pull request)",
        "Install system dependencies",
        "Install cargo-audit",
        "Install cargo-vet",
        "Install cargo-ndk",
        "Install the pinned Android SDK platform and NDK",
        "Install the Rust Android target",
        "Rust cache",
        "Show Rust toolchain",
        "Upload refreshed imports.lock artifact",
    }
)
VET_ARTIFACT_MAX_ZIP_BYTES = 5 * 1024 * 1024
VET_ARTIFACT_MAX_UNCOMPRESSED_BYTES = 10 * 1024 * 1024
VET_ARTIFACT_MAX_FILES = 32
VET_ARTIFACT_ALLOWED_HOSTS = (
    ".blob.core.windows.net",
    ".githubusercontent.com",
)
VET_STORE_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
CONTROLLER_VET_COMMIT_HEADLINE = "Refresh cargo-vet imports.lock for vetted update [dependabot skip]"
VET_ARTIFACT_LEGACY_AGE_DAYS = 7
VET_RERUN_AGED_DAYS = 28
CREATE_COMMIT_ON_BRANCH_MUTATION = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit {
      oid
    }
  }
}
"""
KNOWN_ACTIONS_CONCLUSIONS: frozenset[str] = frozenset(
    {"success", "skipped", "neutral", "failure", "timed_out", "cancelled"}
)
STALE_NOT_STARTED_GRACE_MINUTES = 15
STALE_DIAGNOSTIC_PREFIXES = (
    "pr_base_behind_main:",
    "pr_commit_parent_behind_main:",
    "stale_base:",
    "vet_store_updated_on_main:",
)
STALE_DIAGNOSTIC_EXACT = frozenset({"checked_merge_sha_differs_from_pr_merge_commit"})
VOLATILE_ALERT_ONLY_EXACT = frozenset({"waiting_for_vet", "verifier_run_pending"})
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')

LABEL_SPECS: dict[str, tuple[str, str]] = {
    "dependency-failed": ("B60205", "Dependabot update failed verification or has merge conflicts"),
    "dependency-major": ("D93F0B", "Major dependency update held for maintainer review"),
    "dependency-review": ("FBCA04", "Dependabot update requires maintainer review"),
    "waiting-for-vet": (
        "BFD4F2",
        "Dependabot update passed build checks and is waiting for upstream cargo-vet audits",
    ),
    "needs-local-vet": (
        "E99695",
        "Cargo update has unvetted crate(s) with no or stale upstream cargo-vet audits",
    ),
}
MANAGED_BOT_LABELS = frozenset(LABEL_SPECS.keys())
VET_NEEDS_LOCAL_STEP_RE = re.compile(
    r"^Cargo-vet upstream coverage: needs-local-vet \((?P<detail>[A-Za-z0-9._:@,+\-/ ]{1,180})\)$"
)


class Decision(str, enum.Enum):
    INELIGIBLE = "Ineligible"
    UNKNOWN = "Unknown"
    BLOCKED = "Blocked"
    REVIEW = "Review"
    WAITING = "Waiting"
    STALE = "Stale"
    ELIGIBLE = "Eligible"


class PolicyValidationError(ValueError):
    """Raised when dependabot-policy.json fails strict schema/type validation."""


class PaginationLimitError(RuntimeError):
    """Raised when an API pagination safety bound is exceeded with more data remaining."""


class GitHubApiError(RuntimeError):
    """Structured GitHub REST API error preserving HTTP status, headers, and error codes."""

    def __init__(
        self,
        method: str,
        path: str,
        status: int | None,
        message: str,
        *,
        errors: list[dict[str, Any]] | None = None,
        retry_after: int | None = None,
        rate_limit_remaining: int | None = None,
        rate_limit_reset: int | None = None,
    ) -> None:
        super().__init__(f"gh api {method} {path} failed (HTTP {status}): {message}")
        self.method = method
        self.path = path
        self.status = status
        self.api_message = message
        self.errors = errors or []
        self.retry_after = retry_after
        self.rate_limit_remaining = rate_limit_remaining
        self.rate_limit_reset = rate_limit_reset

    def has_error_code(self, code: str) -> bool:
        return any(isinstance(e, dict) and e.get("code") == code for e in self.errors)


class RateLimitError(GitHubApiError):
    """Raised when GitHub primary or secondary rate limits are exhausted."""


class CratesIoLookupError(RuntimeError):
    """Raised when querying crates.io for version publication metadata fails transiently."""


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
        timeout=15,
    )
    if proc.returncode != 0:
        raise ValueError(f"YAML parse error: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def strict_yaml_load(text: str) -> Any:
    """Parse a single YAML document strictly, rejecting duplicate keys, aliases, and custom tags."""
    if len(text) > 512_000:
        raise ValueError("YAML payload exceeds 512 KiB limit")
    force_ruby = os.environ.get("DEPENDABOT_FORCE_RUBY_YAML") == "1"
    if _yaml is not None and not force_ruby:
        return _strict_yaml_load_pyyaml(text)
    return _strict_yaml_load_ruby(text)


def sha_regex_for_format(object_format: str) -> re.Pattern[str]:
    if object_format == "sha256":
        return SHA256_RE
    if object_format == "sha1":
        return SHA1_RE
    raise PolicyValidationError(f"Unsupported object_format: {object_format!r}")


def sha_hex_fragment_for_format(object_format: str) -> str:
    if object_format == "sha256":
        return "[0-9a-f]{64}"
    if object_format == "sha1":
        return "[0-9a-f]{40}"
    raise PolicyValidationError(f"Unsupported object_format: {object_format!r}")


def compile_step_sha_pattern(pattern: str, object_format: str) -> re.Pattern[str]:
    """Compile `step_sha_pattern`, expanding `{sha}` from the repository's object format."""
    if not isinstance(pattern, str) or not pattern:
        raise PolicyValidationError("step_sha_pattern must be a non-empty string")
    expanded = pattern.replace("{sha}", sha_hex_fragment_for_format(object_format))
    try:
        compiled = re.compile(expanded)
    except re.error as exc:
        raise PolicyValidationError(f"Invalid step_sha_pattern {pattern!r}: {exc}") from exc
    if "sha" not in compiled.groupindex:
        raise PolicyValidationError(f"step_sha_pattern missing (?P<sha>...) group: {pattern!r}")
    return compiled


def _require_bool(mapping: dict[str, Any], key: str, ctx: str) -> bool:
    val = mapping.get(key)
    if type(val) is not bool:
        raise PolicyValidationError(f"{ctx}.{key} must be a JSON boolean, got {val!r}")
    return val


def _require_int(
    mapping: dict[str, Any], key: str, ctx: str, *, min_value: int = 0, max_value: int | None = None
) -> int:
    val = mapping.get(key)
    if type(val) is not int:
        raise PolicyValidationError(f"{ctx}.{key} must be a JSON integer, got {val!r}")
    if val < min_value or (max_value is not None and val > max_value):
        raise PolicyValidationError(f"{ctx}.{key} out of range: {val}")
    return val


def _require_nonempty_str(mapping: dict[str, Any], key: str, ctx: str) -> str:
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise PolicyValidationError(f"{ctx}.{key} must be a non-empty string")
    return val


def validate_policy(policy: Any) -> None:
    """Validate the full policy schema and types before any GitHub API calls."""
    if not isinstance(policy, dict):
        raise PolicyValidationError("Policy root must be a JSON object")
    schema_version = _require_int(policy, "schema_version", "policy", min_value=1, max_value=1)
    if schema_version != 1:
        raise PolicyValidationError(f"Unsupported schema_version: {schema_version}")
    mode = _require_nonempty_str(policy, "mode", "policy")
    if mode not in ("dry-run", "enforce"):
        raise PolicyValidationError(f"Unsupported policy.mode: {mode!r}")
    _require_nonempty_str(policy, "app_bot_login", "policy")
    _require_nonempty_str(policy, "maintainer", "policy")
    _require_int(policy, "dependabot_bot_id", "policy", min_value=1)
    _require_nonempty_str(policy, "dependabot_login", "policy")
    _require_int(policy, "max_commits_per_pr", "policy", min_value=1, max_value=50)
    _require_int(policy, "max_files_per_pr", "policy", min_value=1, max_value=100)
    _require_int(policy, "max_merges_per_repo_per_sweep", "policy", min_value=0, max_value=20)
    _require_int(policy, "max_rebases_per_pr", "policy", min_value=0, max_value=20)
    if "rebase_timeout_hours" in policy:
        _require_int(policy, "rebase_timeout_hours", "policy", min_value=1, max_value=168)
    if "persistent_unknown_hours" in policy:
        _require_int(policy, "persistent_unknown_hours", "policy", min_value=1, max_value=336)
    if "cooldown_days" in policy:
        _require_int(policy, "cooldown_days", "policy", min_value=1, max_value=30)
    if "cooldown_supersede_grace_days" in policy:
        _require_int(policy, "cooldown_supersede_grace_days", "policy", min_value=1, max_value=30)
    cd_days = int(policy.get("cooldown_days", 7))
    grace_days = int(policy.get("cooldown_supersede_grace_days", 12))
    if grace_days < cd_days:
        raise PolicyValidationError(
            f"policy.cooldown_supersede_grace_days ({grace_days}) must be >= policy.cooldown_days ({cd_days})"
        )
    _require_bool(policy, "disallow_zero_major", "policy")
    if "allow_zero_major_patch" in policy:
        _require_bool(policy, "allow_zero_major_patch", "policy")
    _require_bool(policy, "disallow_prerelease", "policy")

    for list_key in ("allowed_committer_logins", "allowed_update_types", "manual_review_package_patterns"):
        val = policy.get(list_key)
        if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
            raise PolicyValidationError(f"policy.{list_key} must be a list of non-empty strings")
    for pat in policy["manual_review_package_patterns"]:
        try:
            re.compile(pat)
        except re.error as exc:
            raise PolicyValidationError(f"Invalid manual_review_package_patterns regex {pat!r}: {exc}") from exc

    repos = policy.get("repositories")
    if not isinstance(repos, dict) or not repos:
        raise PolicyValidationError("policy.repositories must be a non-empty object")
    for repo, repo_cfg in repos.items():
        ctx = f"repositories[{repo!r}]"
        if not isinstance(repo, str) or "/" not in repo or not isinstance(repo_cfg, dict):
            raise PolicyValidationError(f"{ctx} must be an owner/repo mapping")
        obj_fmt = _require_nonempty_str(repo_cfg, "object_format", ctx)
        sha_regex_for_format(obj_fmt)
        _require_nonempty_str(repo_cfg, "default_branch", ctx)
        _require_bool(repo_cfg, "allow_triage", ctx)
        _require_bool(repo_cfg, "allow_automerge", ctx)
        ecos = repo_cfg.get("ecosystems")
        if not isinstance(ecos, dict) or not ecos:
            raise PolicyValidationError(f"{ctx}.ecosystems must be a non-empty object")
        for eco_name, eco_cfg in ecos.items():
            ectx = f"{ctx}.ecosystems[{eco_name!r}]"
            if eco_name not in VALID_ECOSYSTEMS:
                raise PolicyValidationError(f"{ectx}: unrecognized ecosystem")
            if not isinstance(eco_cfg, dict):
                raise PolicyValidationError(f"{ectx} must be an object")
            _require_nonempty_str(eco_cfg, "branch_prefix", ectx)
            _require_nonempty_str(eco_cfg, "verifier_workflow_path", ectx)
            req_jobs = eco_cfg.get("required_jobs")
            if not isinstance(req_jobs, list) or not req_jobs or not all(isinstance(j, str) and j for j in req_jobs):
                raise PolicyValidationError(f"{ectx}.required_jobs must be a non-empty string list")
            compile_step_sha_pattern(_require_nonempty_str(eco_cfg, "step_sha_pattern", ectx), obj_fmt)
            if eco_name == "github_actions":
                for k in ("allowed_workflow_files", "excluded_workflow_files"):
                    arr = eco_cfg.get(k)
                    if not isinstance(arr, list) or not all(isinstance(x, str) and x for x in arr):
                        raise PolicyValidationError(f"{ectx}.{k} must be a list of strings")
                write_perms = eco_cfg.get("allowed_workflow_write_permissions")
                if write_perms is not None:
                    if not isinstance(write_perms, dict):
                        raise PolicyValidationError(
                            f"{ectx}.allowed_workflow_write_permissions must be an object"
                        )
                    allowed_set = set(eco_cfg["allowed_workflow_files"])
                    excluded_set = set(eco_cfg["excluded_workflow_files"])
                    for wf_path, perms in write_perms.items():
                        if (
                            not isinstance(wf_path, str)
                            or wf_path not in allowed_set
                            or wf_path in excluded_set
                        ):
                            raise PolicyValidationError(
                                f"{ectx}.allowed_workflow_write_permissions[{wf_path!r}] "
                                "must reference an allowed, non-excluded workflow"
                            )
                        if (
                            not isinstance(perms, list)
                            or not perms
                            or not all(isinstance(p, str) and p for p in perms)
                        ):
                            raise PolicyValidationError(
                                f"{ectx}.allowed_workflow_write_permissions[{wf_path!r}] "
                                "must be a non-empty list of strings"
                            )
                        disallowed_perms = sorted(set(perms) - ALLOWED_WORKFLOW_WRITE_PERMISSIONS)
                        if disallowed_perms:
                            raise PolicyValidationError(
                                f"{ectx}.allowed_workflow_write_permissions[{wf_path!r}] "
                                f"contains disallowed write permissions: {disallowed_perms}"
                            )
            else:
                pats = eco_cfg.get("allowed_file_patterns")
                if not isinstance(pats, list) or not all(isinstance(x, str) and x for x in pats):
                    raise PolicyValidationError(f"{ectx}.allowed_file_patterns must be a list of regex strings")
                for p in pats:
                    try:
                        re.compile(p)
                    except re.error as exc:
                        raise PolicyValidationError(f"{ectx}.allowed_file_patterns invalid regex {p!r}: {exc}") from exc
                if "vet_store_paths" in eco_cfg:
                    vpaths = eco_cfg.get("vet_store_paths")
                    if not isinstance(vpaths, list) or not vpaths or not all(isinstance(x, str) and x for x in vpaths):
                        raise PolicyValidationError(f"{ectx}.vet_store_paths must be a non-empty string list")
                    if len(set(vpaths)) != len(vpaths):
                        raise PolicyValidationError(f"{ectx}.vet_store_paths contains duplicate paths")
                    for vp in vpaths:
                        parts = vp.split("/")
                        if (
                            not VET_STORE_PATH_RE.fullmatch(vp)
                            or vp.startswith("/")
                            or vp.endswith("/")
                            or any(seg in ("", ".", "..") for seg in parts)
                            or parts[-1] != "supply-chain"
                        ):
                            raise PolicyValidationError(f"{ectx}.vet_store_paths invalid relative path: {vp!r}")


def parse_version_tuple(
    version: str, *, allow_v_prefix: bool = False, allow_two_part: bool = False
) -> tuple[int, int, int] | None:
    """Parse a strict SemVer version (or optional v-prefixed 2/3-part Actions version)."""
    rx = ACTIONS_SEMVER_RE if (allow_v_prefix or allow_two_part) else STRICT_SEMVER_RE
    m = rx.fullmatch(version)
    if not m:
        return None
    if not allow_v_prefix and version.startswith("v"):
        return None
    patch_str = m.group("patch")
    if patch_str is None and not allow_two_part:
        return None
    return (int(m.group("major")), int(m.group("minor")), int(patch_str or "0"))


def classify_version(
    version: str,
    disallow_zero_major: bool,
    disallow_prerelease: bool,
    *,
    ecosystem: str = "cargo",
    update_type: str | None = None,
    allow_zero_major_patch: bool = False,
) -> list[str]:
    """Validate a single version string using ecosystem-appropriate SemVer rules."""
    is_actions = ecosystem == "github_actions"
    parsed = parse_version_tuple(version, allow_v_prefix=is_actions, allow_two_part=is_actions)
    if parsed is None:
        if disallow_prerelease and "-" in version:
            return ["prerelease_version"]
        return ["unrecognized_version_format"]
    if disallow_zero_major and parsed[0] == 0:
        if not (
            allow_zero_major_patch
            and parsed[1] > 0
            and update_type == "version-update:semver-patch"
        ):
            return ["zero_major_version"]
    return []


def classify_version_delta(
    old_version: str,
    new_version: str,
    *,
    disallow_zero_major: bool,
    disallow_prerelease: bool,
    ecosystem: str = "cargo",
    allow_zero_major_patch: bool = False,
) -> tuple[str | None, list[str]]:
    """Independently compute actual SemVer update type from old -> new versions."""
    is_actions = ecosystem == "github_actions"
    old_t = parse_version_tuple(old_version, allow_v_prefix=is_actions, allow_two_part=is_actions)
    new_t = parse_version_tuple(new_version, allow_v_prefix=is_actions, allow_two_part=is_actions)
    reasons: list[str] = []
    if old_t is None or new_t is None:
        if disallow_prerelease and ("-" in old_version or "-" in new_version):
            reasons.append("prerelease_version")
        else:
            reasons.append("unrecognized_version_format")
        return None, reasons
    if disallow_zero_major and (old_t[0] == 0 or new_t[0] == 0):
        is_zero_major_patch = (
            old_t[0] == 0
            and new_t[0] == 0
            and old_t[1] > 0
            and new_t[1] == old_t[1]
            and new_t[2] > old_t[2]
        )
        if not (allow_zero_major_patch and is_zero_major_patch):
            reasons.append("zero_major_version")
    if new_t <= old_t:
        reasons.append("version_downgrade_or_equal")
        return None, reasons
    if new_t[0] > old_t[0]:
        return "version-update:semver-major", reasons
    if new_t[1] > old_t[1]:
        return "version-update:semver-minor", reasons
    return "version-update:semver-patch", reasons


@dataclasses.dataclass(frozen=True)
class DependencyChange:
    name: str
    version: str
    update_type: str


@dataclasses.dataclass(frozen=True)
class CargoCooldownDrift:
    file_path: str
    crate: str
    old_version: str
    declared_version: str
    actual_version: str


@dataclasses.dataclass(frozen=True)
class CargoCooldownEdgeMismatch:
    file_path: str
    reason: str
    substitutions: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class WorkflowPinChange:
    location: str
    action_ref: str
    action_repo: str
    old_sha: str
    new_sha: str
    old_comment_tag: str | None
    new_comment_tag: str | None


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
    declared_deps: list[DependencyChange],
    sensitive_res: list[re.Pattern[str]],
    allowed_update_types: set[str],
    disallow_zero_major: bool,
    disallow_prerelease: bool,
    allow_zero_major_patch: bool = False,
    cooldown_candidates: list[CargoCooldownDrift] | None = None,
    cooldown_edge_mismatches: list[CargoCooldownEdgeMismatch] | None = None,
    file_path: str = "Cargo.lock",
) -> tuple[list[str], set[str]]:
    """Verify Cargo.lock delta matches declared updates (versions, checksums, sources, deps)."""
    reasons: list[str] = []
    matched_declared: set[str] = set()
    try:
        old_lock = tomllib.loads(old_text)
        new_lock = tomllib.loads(new_text)
    except Exception as exc:
        return [f"cargo_lock_parse_error:{type(exc).__name__}"], matched_declared

    # Reject any non-`package` top-level lockfile structure changes (e.g. version/metadata).
    old_meta = {k: v for k, v in old_lock.items() if k != "package"}
    new_meta = {k: v for k, v in new_lock.items() if k != "package"}
    if old_meta != new_meta:
        reasons.append("cargo_lock_non_package_section_changed")

    PkgRecord = tuple[str, str | None, str | None, tuple[str, ...]]

    def _pkg_map(doc: dict[str, Any]) -> tuple[dict[str, list[PkgRecord]], list[str]]:
        pkgs: dict[str, list[PkgRecord]] = {}
        errs: list[str] = []
        raw_pkgs = doc.get("package")
        if not isinstance(raw_pkgs, list):
            return pkgs, ["cargo_lock_missing_package_list"]
        for pkg in raw_pkgs:
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                errs.append("cargo_lock_invalid_package_entry")
                continue
            extra_keys = set(pkg.keys()) - {"name", "version", "source", "checksum", "dependencies"}
            if extra_keys:
                errs.append(f"cargo_lock_unexpected_pkg_keys:{pkg['name']}")
                continue
            name = pkg["name"]
            version = str(pkg.get("version", ""))
            source = pkg.get("source")
            checksum = pkg.get("checksum")
            deps_raw = pkg.get("dependencies") or []
            if not isinstance(deps_raw, list) or not all(isinstance(d, str) for d in deps_raw):
                errs.append(f"cargo_lock_invalid_deps:{name}")
                continue
            rec: PkgRecord = (
                version,
                str(source) if source is not None else None,
                str(checksum) if checksum is not None else None,
                tuple(sorted(deps_raw)),
            )
            pkgs.setdefault(name, []).append(rec)
        for vals in pkgs.values():
            vals.sort()
        return pkgs, errs

    old_pkgs, old_errs = _pkg_map(old_lock)
    new_pkgs, new_errs = _pkg_map(new_lock)
    reasons.extend(old_errs + new_errs)
    if old_errs or new_errs:
        return reasons, matched_declared

    added = sorted(set(new_pkgs) - set(old_pkgs))
    removed = sorted(set(old_pkgs) - set(new_pkgs))
    if added:
        reasons.append(f"cargo_lock_packages_added:{','.join(added[:5])}")
    if removed:
        reasons.append(f"cargo_lock_packages_removed:{','.join(removed[:5])}")

    declared_by_name: dict[str, list[DependencyChange]] = {}
    for dep in declared_deps:
        declared_by_name.setdefault(dep.name, []).append(dep)

    changed_pkgs: list[str] = []
    for name in sorted(set(old_pkgs) & set(new_pkgs)):
        if old_pkgs[name] == new_pkgs[name]:
            continue
        changed_pkgs.append(name)
        if any(rx.search(name) for rx in sensitive_res):
            reasons.append(f"cargo_lock_sensitive_package_changed:{name}")

        old_entries = old_pkgs[name]
        new_entries = new_pkgs[name]
        if len(old_entries) != len(new_entries):
            reasons.append(f"cargo_lock_multiplicity_changed:{name}")
            continue

        # Identify the exact changed entries using multiset difference.
        old_counter = collections.Counter(old_entries)
        new_counter = collections.Counter(new_entries)
        removed_entries = list((old_counter - new_counter).elements())
        added_entries = list((new_counter - old_counter).elements())

        if len(removed_entries) != 1 or len(added_entries) != 1:
            reasons.append(f"cargo_lock_ambiguous_multiversion_change:{name}")
            continue

        old_ver, old_src, old_cksum, old_deps = removed_entries[0]
        new_ver, new_src, new_cksum, new_deps = added_entries[0]

        if old_src != new_src or new_src not in (None, CRATES_IO_SOURCE):
            reasons.append(f"cargo_lock_source_changed:{name}")
        if new_src == CRATES_IO_SOURCE and (not new_cksum or not SHA256_RE.fullmatch(new_cksum)):
            reasons.append(f"cargo_lock_invalid_checksum:{name}")

        def _parse_edge(edge: str) -> tuple[str, str | None]:
            parts = edge.split(" ", 1)
            return parts[0], parts[1] if len(parts) == 2 else None

        def _validate_dep_edges(
            prev_deps: tuple[str, ...], next_deps: tuple[str, ...]
        ) -> tuple[bool, tuple[tuple[str, str], ...]]:
            if prev_deps == next_deps:
                return True, ()
            prev_set = set(prev_deps)
            next_set = set(next_deps)
            removed_edges = sorted(prev_set - next_set)
            added_edges = sorted(next_set - prev_set)
            # Only permit exact 1-to-1 version-suffix substitutions on declared dependencies.
            if len(removed_edges) != len(added_edges):
                return False, ()
            rem_by_crate: dict[str, list[str | None]] = {}
            add_by_crate: dict[str, list[str | None]] = {}
            for e in removed_edges:
                cn, cv = _parse_edge(e)
                rem_by_crate.setdefault(cn, []).append(cv)
            for e in added_edges:
                cn, cv = _parse_edge(e)
                add_by_crate.setdefault(cn, []).append(cv)
            if set(rem_by_crate.keys()) != set(add_by_crate.keys()):
                return False, ()
            if not set(rem_by_crate.keys()).issubset(set(declared_by_name.keys())):
                return False, ()
            mismatched_subs: list[tuple[str, str]] = []
            for cn in rem_by_crate:
                if len(rem_by_crate[cn]) != len(add_by_crate[cn]):
                    return False, ()
                # Every replacement edge must carry the declared target version (or disambiguated version).
                decl_versions = {d.version for d in declared_by_name[cn]}
                for v in add_by_crate[cn]:
                    if v is None:
                        return False, ()
                    ver_tok = v.split(" ", 1)[0]
                    if ver_tok not in decl_versions:
                        mismatched_subs.append((cn, ver_tok))
            if mismatched_subs:
                return False, tuple(sorted(set(mismatched_subs)))
            return True, ()

        # Same version modified (checksum or dependency-edge tampering on an unchanged version!).
        if old_ver == new_ver:
            if old_cksum != new_cksum:
                reasons.append(f"cargo_lock_checksum_changed_without_version_bump:{name}@{old_ver}")
            edges_ok, edge_subs = _validate_dep_edges(old_deps, new_deps)
            if not edges_ok:
                edge_reason = f"cargo_lock_deps_changed_without_version_bump:{name}@{old_ver}"
                reasons.append(edge_reason)
                if cooldown_edge_mismatches is not None and edge_subs:
                    cooldown_edge_mismatches.append(
                        CargoCooldownEdgeMismatch(
                            file_path=file_path,
                            reason=f"{file_path}:{edge_reason}",
                            substitutions=edge_subs,
                        )
                    )
            continue

        # Version changed: also verify dependency graph did not silently add/remove dependencies!
        edges_ok, edge_subs = _validate_dep_edges(old_deps, new_deps)
        if not edges_ok:
            edge_reason = f"cargo_lock_dependency_graph_changed:{name}"
            reasons.append(edge_reason)
            if cooldown_edge_mismatches is not None and edge_subs:
                cooldown_edge_mismatches.append(
                    CargoCooldownEdgeMismatch(
                        file_path=file_path,
                        reason=f"{file_path}:{edge_reason}",
                        substitutions=edge_subs,
                    )
                )

        # Version changed: must match declared metadata and actual SemVer delta!
        decls = declared_by_name.get(name)
        if not decls:
            reasons.append(f"cargo_lock_undeclared_transitive_change:{name}")
            continue
        if len(decls) != 1:
            reasons.append(f"cargo_lock_ambiguous_declared_dependency:{name}")
            continue
        decl = decls[0]
        if decl.version != new_ver:
            reasons.append(f"cargo_lock_version_mismatch:{name}:declared={decl.version}:actual={new_ver}")
            if (
                cooldown_candidates is not None
                and old_ver != decl.version
                and not any(rx.search(name) for rx in sensitive_res)
            ):
                old_to_new_type, old_to_new_errs = classify_version_delta(
                    old_ver,
                    new_ver,
                    disallow_zero_major=disallow_zero_major,
                    disallow_prerelease=disallow_prerelease,
                    ecosystem="cargo",
                    allow_zero_major_patch=allow_zero_major_patch,
                )
                decl_to_new_type, decl_to_new_errs = classify_version_delta(
                    decl.version,
                    new_ver,
                    disallow_zero_major=disallow_zero_major,
                    disallow_prerelease=disallow_prerelease,
                    ecosystem="cargo",
                    allow_zero_major_patch=allow_zero_major_patch,
                )
                if (
                    not old_to_new_errs
                    and not decl_to_new_errs
                    and old_to_new_type == decl.update_type
                    and old_to_new_type in allowed_update_types
                    and decl_to_new_type == "version-update:semver-patch"
                ):
                    cooldown_candidates.append(
                        CargoCooldownDrift(
                            file_path=file_path,
                            crate=name,
                            old_version=old_ver,
                            declared_version=decl.version,
                            actual_version=new_ver,
                        )
                    )
            continue

        actual_type, delta_reasons = classify_version_delta(
            old_ver,
            new_ver,
            disallow_zero_major=disallow_zero_major,
            disallow_prerelease=disallow_prerelease,
            ecosystem="cargo",
            allow_zero_major_patch=allow_zero_major_patch,
        )
        for dr in delta_reasons:
            reasons.append(f"cargo_lock_{dr}:{name}@{old_ver}->{new_ver}")
        if actual_type is None or actual_type not in allowed_update_types:
            reasons.append(f"cargo_lock_disallowed_delta:{name}:{old_ver}->{new_ver}:{actual_type}")
        elif actual_type != decl.update_type:
            reasons.append(
                f"cargo_lock_update_type_mismatch:{name}:declared={decl.update_type}:actual={actual_type}"
            )
        else:
            matched_declared.add(name)

    if not changed_pkgs and not added and not removed:
        reasons.append("cargo_lock_no_package_version_change")
    return reasons, matched_declared


def _gradle_library_coord(entry: Any) -> tuple[str | None, str | None, str | None]:
    """Return `(coordinate, version_ref, inline_version)` for a `[libraries]` entry."""
    if isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) == 3 and all(parts):
            return f"{parts[0]}:{parts[1]}", None, parts[2]
        return None, None, None
    if not isinstance(entry, dict):
        return None, None, None
    allowed_keys = {"module", "group", "name", "version"}
    if not set(entry.keys()).issubset(allowed_keys):
        return None, None, None
    if "module" in entry:
        if "group" in entry or "name" in entry or not isinstance(entry["module"], str):
            return None, None, None
        coord = entry["module"]
    elif "group" in entry and "name" in entry:
        if not isinstance(entry["group"], str) or not isinstance(entry["name"], str):
            return None, None, None
        coord = f"{entry['group']}:{entry['name']}"
    else:
        return None, None, None

    ver = entry.get("version")
    if ver is None:
        return coord, None, None
    if isinstance(ver, str):
        return coord, None, ver
    if isinstance(ver, dict) and set(ver.keys()) == {"ref"} and isinstance(ver["ref"], str):
        return coord, ver["ref"], None
    return None, None, None


def _gradle_plugin_coord(entry: Any) -> tuple[str | None, str | None, str | None]:
    """Return `(plugin_id, version_ref, inline_version)` for a `[plugins]` entry."""
    if isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) == 2 and all(parts):
            return parts[0], None, parts[1]
        return None, None, None
    if not isinstance(entry, dict):
        return None, None, None
    if not set(entry.keys()).issubset({"id", "version"}) or not isinstance(entry.get("id"), str):
        return None, None, None
    pid = entry["id"]
    ver = entry.get("version")
    if isinstance(ver, str):
        return pid, None, ver
    if isinstance(ver, dict) and set(ver.keys()) == {"ref"} and isinstance(ver["ref"], str):
        return pid, ver["ref"], None
    return None, None, None


def inspect_gradle_catalog_delta(
    old_text: str,
    new_text: str,
    declared_deps: list[DependencyChange],
    sensitive_res: list[re.Pattern[str]],
    allowed_update_types: set[str],
    disallow_zero_major: bool,
    disallow_prerelease: bool,
    allow_zero_major_patch: bool = False,
) -> tuple[list[str], set[str]]:
    """Conservatively verify `gradle/libs.versions.toml` changes against declared updates."""
    reasons: list[str] = []
    matched_declared: set[str] = set()
    try:
        old_cat = tomllib.loads(old_text)
        new_cat = tomllib.loads(new_text)
    except Exception as exc:
        return [f"gradle_catalog_parse_error:{type(exc).__name__}"], matched_declared

    allowed_sections = {"versions", "libraries", "plugins", "bundles"}
    if set(old_cat.keys()) != set(new_cat.keys()) or not set(new_cat.keys()).issubset(allowed_sections):
        return ["gradle_catalog_sections_changed"], matched_declared
    if old_cat.get("bundles") != new_cat.get("bundles"):
        reasons.append("gradle_catalog_bundles_changed")

    old_versions = old_cat.get("versions") or {}
    new_versions = new_cat.get("versions") or {}
    old_libs = old_cat.get("libraries") or {}
    new_libs = new_cat.get("libraries") or {}
    old_plugins = old_cat.get("plugins") or {}
    new_plugins = new_cat.get("plugins") or {}
    if not all(isinstance(x, dict) for x in (old_versions, new_versions, old_libs, new_libs, old_plugins, new_plugins)):
        return ["gradle_catalog_invalid_table_type"], matched_declared

    if set(old_versions.keys()) != set(new_versions.keys()):
        reasons.append("gradle_catalog_version_keys_changed")
    if set(old_libs.keys()) != set(new_libs.keys()):
        reasons.append("gradle_catalog_library_aliases_changed")
    if set(old_plugins.keys()) != set(new_plugins.keys()):
        reasons.append("gradle_catalog_plugin_aliases_changed")
    if reasons:
        return reasons, matched_declared

    def _normalize_gradle_alias(alias: str) -> str:
        # Gradle AliasNormalizer normalizes '-', '_', and '.' separators equivalently (case-insensitive).
        return re.sub(r"[-_.]+", ".", alias.strip()).lower()

    norm_to_vkey: dict[str, str] = {}
    for vkey in sorted(old_versions.keys()):
        nkey = _normalize_gradle_alias(vkey)
        if nkey in norm_to_vkey:
            reasons.append(f"gradle_catalog_version_alias_collision:{norm_to_vkey[nkey]}~{vkey}")
        norm_to_vkey[nkey] = vkey
    if reasons:
        return reasons, matched_declared

    changed_version_keys: dict[str, tuple[str, str, str]] = {}  # norm_key -> (raw_key, ov, nv)
    for vkey in sorted(old_versions.keys()):
        ov, nv = old_versions[vkey], new_versions[vkey]
        if ov == nv:
            continue
        if not isinstance(ov, str) or not isinstance(nv, str):
            reasons.append(f"gradle_catalog_complex_version_constraint:{vkey}")
            continue
        changed_version_keys[_normalize_gradle_alias(vkey)] = (vkey, ov, nv)

    # Resolve all affected libraries and plugins (either via changed version.ref or inline version).
    affected_coords: list[tuple[str, str, str]] = []  # (coordinate, old_ver, new_ver)
    referenced_changed_vkeys: set[str] = set()

    for section_name, old_tbl, new_tbl, parser in (
        ("libraries", old_libs, new_libs, _gradle_library_coord),
        ("plugins", old_plugins, new_plugins, _gradle_plugin_coord),
    ):
        for alias in sorted(old_tbl.keys()):
            o_coord, o_ref, o_inline = parser(old_tbl[alias])
            n_coord, n_ref, n_inline = parser(new_tbl[alias])
            if o_coord is None or n_coord is None:
                if old_tbl[alias] != new_tbl[alias]:
                    reasons.append(f"gradle_catalog_unparseable_{section_name}_entry:{alias}")
                continue
            o_nref = _normalize_gradle_alias(o_ref) if o_ref is not None else None
            n_nref = _normalize_gradle_alias(n_ref) if n_ref is not None else None
            if o_coord != n_coord or o_nref != n_nref:
                reasons.append(f"gradle_catalog_coordinate_or_ref_changed:{section_name}.{alias}")
                continue
            if o_inline != n_inline:
                if o_inline is None or n_inline is None:
                    reasons.append(f"gradle_catalog_version_shape_changed:{section_name}.{alias}")
                    continue
                affected_coords.append((o_coord, o_inline, n_inline))
            elif o_nref is not None and o_nref in changed_version_keys:
                referenced_changed_vkeys.add(o_nref)
                _, ov, nv = changed_version_keys[o_nref]
                affected_coords.append((o_coord, ov, nv))

    unreferenced_vkeys = sorted(
        changed_version_keys[nk][0]
        for nk in (set(changed_version_keys.keys()) - referenced_changed_vkeys)
    )
    if unreferenced_vkeys:
        reasons.append(f"gradle_catalog_unreferenced_version_changed:{','.join(unreferenced_vkeys[:5])}")
    if not affected_coords and not reasons:
        reasons.append("gradle_catalog_no_dependency_version_change")
        return reasons, matched_declared

    declared_by_name: dict[str, list[DependencyChange]] = {}
    for dep in declared_deps:
        declared_by_name.setdefault(dep.name, []).append(dep)

    for coord, old_ver, new_ver in affected_coords:
        if any(rx.search(coord) for rx in sensitive_res):
            reasons.append(f"gradle_catalog_sensitive_package_changed:{coord}")
        decls = declared_by_name.get(coord)
        if not decls:
            reasons.append(f"gradle_catalog_undeclared_dependency_changed:{coord}")
            continue
        if len(decls) != 1:
            reasons.append(f"gradle_catalog_ambiguous_declared_dependency:{coord}")
            continue
        decl = decls[0]
        if decl.version != new_ver:
            reasons.append(f"gradle_catalog_version_mismatch:{coord}:declared={decl.version}:actual={new_ver}")
            continue
        actual_type, delta_reasons = classify_version_delta(
            old_ver,
            new_ver,
            disallow_zero_major=disallow_zero_major,
            disallow_prerelease=disallow_prerelease,
            ecosystem="gradle",
            allow_zero_major_patch=allow_zero_major_patch,
        )
        for dr in delta_reasons:
            reasons.append(f"gradle_catalog_{dr}:{coord}@{old_ver}->{new_ver}")
        if actual_type is None or actual_type not in allowed_update_types:
            reasons.append(f"gradle_catalog_disallowed_delta:{coord}:{old_ver}->{new_ver}:{actual_type}")
        elif actual_type != decl.update_type:
            reasons.append(
                f"gradle_catalog_update_type_mismatch:{coord}:declared={decl.update_type}:actual={actual_type}"
            )
        else:
            matched_declared.add(coord)

    return reasons, matched_declared


def _strip_maven_ns(tag: Any, expected_ns: str) -> str | None:
    if not isinstance(tag, str):
        return None
    if expected_ns:
        if not tag.startswith(expected_ns):
            return None
        return tag[len(expected_ns) :]
    if tag.startswith("{"):
        return None
    return tag


def _maven_child_text(elem: ET.Element, child_name: str, expected_ns: str) -> str | None:
    matches: list[ET.Element] = [
        child for child in elem if _strip_maven_ns(child.tag, expected_ns) == child_name
    ]
    if len(matches) != 1 or len(matches[0]) != 0:
        return None
    return (matches[0].text or "").strip()


def inspect_maven_pom_delta(
    old_text: str,
    new_text: str,
    declared_deps: list[DependencyChange],
    sensitive_res: list[re.Pattern[str]],
    allowed_update_types: set[str],
    disallow_zero_major: bool,
    disallow_prerelease: bool,
    allow_zero_major_patch: bool = False,
) -> tuple[list[str], set[str]]:
    """Conservatively verify Maven `pom.xml` version-only changes against declared updates."""
    reasons: list[str] = []
    matched_declared: set[str] = set()
    if len(old_text.encode("utf-8")) > 512_000 or len(new_text.encode("utf-8")) > 512_000:
        return ["maven_pom_exceeds_size_limit"], matched_declared
    if XML_FORBIDDEN_DECL_RE.search(old_text) or XML_FORBIDDEN_DECL_RE.search(new_text):
        return ["maven_pom_forbidden_xml_declaration"], matched_declared
    try:
        old_root = ET.fromstring(
            old_text,
            parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)),
        )
        new_root = ET.fromstring(
            new_text,
            parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)),
        )
    except Exception as exc:
        return [f"maven_pom_parse_error:{type(exc).__name__}"], matched_declared

    if old_root.tag != new_root.tag or old_root.tag not in (f"{MAVEN_POM_NS}project", "project"):
        return ["maven_pom_invalid_root"], matched_declared
    ns = MAVEN_POM_NS if old_root.tag.startswith(MAVEN_POM_NS) else ""

    inline_version_paths = {
        ("project", "dependencies", "dependency", "version"),
        ("project", "dependencyManagement", "dependencies", "dependency", "version"),
        ("project", "build", "plugins", "plugin", "version"),
        ("project", "build", "pluginManagement", "plugins", "plugin", "version"),
    }
    changed_props: dict[str, tuple[str, str]] = {}
    inline_changes: list[tuple[ET.Element, ET.Element, str, str]] = []
    structural_errors: list[str] = []

    def _walk_compare(
        old_el: ET.Element,
        new_el: ET.Element,
        path: tuple[str, ...],
        parent_old: ET.Element | None = None,
        parent_new: ET.Element | None = None,
    ) -> None:
        if old_el.tag != new_el.tag:
            structural_errors.append(f"maven_pom_tag_changed:{'/'.join(path)}")
            return
        if old_el.attrib != new_el.attrib:
            structural_errors.append(f"maven_pom_attr_changed:{'/'.join(path)}")
            return
        if (old_el.tail or "") != (new_el.tail or ""):
            structural_errors.append(f"maven_pom_tail_changed:{'/'.join(path)}")
            return
        if (old_el.text or "") != (new_el.text or ""):
            old_val = (old_el.text or "").strip()
            new_val = (new_el.text or "").strip()
            if len(path) == 3 and path[:2] == ("project", "properties") and isinstance(old_el.tag, str):
                prop_name = path[2]
                if len(old_el) != 0 or len(new_el) != 0 or not old_val or not new_val:
                    structural_errors.append(f"maven_pom_invalid_property:{prop_name}")
                elif prop_name in changed_props:
                    structural_errors.append(f"maven_pom_duplicate_property:{prop_name}")
                else:
                    changed_props[prop_name] = (old_val, new_val)
            elif path in inline_version_paths and parent_old is not None and parent_new is not None:
                if len(old_el) != 0 or len(new_el) != 0 or not old_val or not new_val:
                    structural_errors.append(f"maven_pom_invalid_inline_version:{'/'.join(path)}")
                else:
                    inline_changes.append((parent_old, parent_new, old_val, new_val))
            else:
                structural_errors.append(f"maven_pom_unexpected_change:{'/'.join(path)}")
        old_children = list(old_el)
        new_children = list(new_el)
        if len(old_children) != len(new_children):
            structural_errors.append(f"maven_pom_children_changed:{'/'.join(path)}")
            return
        for oc, nc in zip(old_children, new_children):
            if callable(oc.tag) or callable(nc.tag):
                if oc.tag != nc.tag or (oc.text or "") != (nc.text or "") or (oc.tail or "") != (nc.tail or ""):
                    structural_errors.append(f"maven_pom_comment_or_pi_changed:{'/'.join(path)}")
                continue
            cname = _strip_maven_ns(oc.tag, ns)
            if cname is None:
                structural_errors.append(f"maven_pom_unexpected_namespace:{'/'.join(path)}")
                return
            _walk_compare(oc, nc, path + (cname,), old_el, new_el)

    _walk_compare(old_root, new_root, ("project",))
    if structural_errors:
        return structural_errors[:5], matched_declared

    # Reject duplicate property definitions in <properties>.
    seen_props: set[str] = set()
    for child in old_root:
        if _strip_maven_ns(child.tag, ns) == "properties":
            for p_el in child:
                if callable(p_el.tag):
                    continue
                pname = _strip_maven_ns(p_el.tag, ns)
                if pname is None:
                    return ["maven_pom_invalid_property_tag"], matched_declared
                if pname in seen_props:
                    return [f"maven_pom_duplicate_property:{pname}"], matched_declared
                seen_props.add(pname)

    # Ensure no changed property is referenced outside dependency/plugin <version> tags
    # (including element text, tail text, or attribute values).
    def _check_prop_refs(elem: ET.Element, path: tuple[str, ...]) -> None:
        if not callable(elem.tag) and changed_props:
            text = elem.text or ""
            if "${" in text:
                refs = set(MAVEN_ANY_PROP_RE.findall(text))
                if refs & set(changed_props.keys()):
                    if path not in inline_version_paths or not MAVEN_PROP_REF_RE.fullmatch(text.strip()):
                        reasons.append(f"maven_pom_property_used_outside_version:{'/'.join(path)}")
            tail = elem.tail or ""
            if "${" in tail and (set(MAVEN_ANY_PROP_RE.findall(tail)) & set(changed_props.keys())):
                reasons.append(f"maven_pom_property_used_in_tail:{'/'.join(path)}")
            for attr_val in elem.attrib.values():
                if "${" in attr_val and (set(MAVEN_ANY_PROP_RE.findall(attr_val)) & set(changed_props.keys())):
                    reasons.append(f"maven_pom_property_used_in_attr:{'/'.join(path)}")
        for child in elem:
            if callable(child.tag):
                continue
            cname = _strip_maven_ns(child.tag, ns)
            if cname is not None:
                _check_prop_refs(child, path + (cname,))

    if changed_props:
        _check_prop_refs(old_root, ("project",))
        if reasons:
            return reasons[:5], matched_declared

    affected_by_coord: dict[str, tuple[str, str]] = {}

    def _record_coord(coord: str, old_v: str, new_v: str) -> None:
        prev = affected_by_coord.get(coord)
        if prev is not None and prev != (old_v, new_v):
            reasons.append(f"maven_pom_conflicting_versions_for_coord:{coord}")
            return
        affected_by_coord[coord] = (old_v, new_v)

    # Reject raw-text changes outside approved single-line `<version>` or `<property>` entries.
    # This closes gaps that ElementTree discards: prolog/epilog comments or PIs, XML declarations,
    # and raw `xmlns` attribute changes.
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    if len(old_lines) != len(new_lines):
        return ["maven_pom_line_structure_changed"], matched_declared
    for line_no, (ol, nl) in enumerate(zip(old_lines, new_lines), start=1):
        if ol == nl:
            continue
        om = MAVEN_SINGLE_TAG_LINE_RE.fullmatch(ol)
        nm = MAVEN_SINGLE_TAG_LINE_RE.fullmatch(nl)
        if not om or not nm:
            return [f"maven_pom_unexpected_line_change:{line_no}"], matched_declared
        if (
            om.group("lead") != nm.group("lead")
            or om.group("trail") != nm.group("trail")
            or om.group("tag") != nm.group("tag")
        ):
            return [f"maven_pom_unexpected_line_change:{line_no}"], matched_declared
        local_tag = om.group("tag").rsplit(":", 1)[-1]
        if local_tag != "version" and local_tag not in changed_props:
            return [f"maven_pom_unexpected_line_change:{line_no}"], matched_declared

    # Collect inline version changes.
    for parent_old, _parent_new, old_v, new_v in inline_changes:
        gid = _maven_child_text(parent_old, "groupId", ns)
        aid = _maven_child_text(parent_old, "artifactId", ns)
        if not gid or not aid or "${" in gid or "${" in aid:
            reasons.append("maven_pom_unresolvable_inline_coordinate")
            continue
        parent_name = _strip_maven_ns(parent_old.tag, ns)
        if parent_name == "dependency":
            scope_val = _maven_child_text(parent_old, "scope", ns)
            type_val = _maven_child_text(parent_old, "type", ns)
            if (scope_val and scope_val.lower() == "import") or (type_val and type_val.lower() == "pom"):
                reasons.append(f"maven_pom_bom_import_requires_review:{gid}:{aid}")
                continue
        _record_coord(f"{gid}:{aid}", old_v, new_v)

    # Collect property-driven version changes across dependencies and plugins.
    referenced_props: set[str] = set()
    coord_containers = (
        ("dependencies", "dependency"),
        ("dependencyManagement", "dependencies", "dependency"),
        ("build", "plugins", "plugin"),
        ("build", "pluginManagement", "plugins", "plugin"),
    )

    def _iter_items(root: ET.Element, chain: tuple[str, ...]) -> list[ET.Element]:
        current = [root]
        for seg in chain:
            nxt: list[ET.Element] = []
            for node in current:
                for ch in node:
                    if not callable(ch.tag) and _strip_maven_ns(ch.tag, ns) == seg:
                        nxt.append(ch)
            current = nxt
        return current

    if changed_props:
        for chain in coord_containers:
            for item in _iter_items(old_root, chain):
                ver_text = _maven_child_text(item, "version", ns)
                if not ver_text:
                    continue
                pm = MAVEN_PROP_REF_RE.fullmatch(ver_text)
                if not pm:
                    continue
                prop_name = pm.group(1)
                if prop_name not in changed_props:
                    continue
                referenced_props.add(prop_name)
                gid = _maven_child_text(item, "groupId", ns)
                aid = _maven_child_text(item, "artifactId", ns)
                if not gid or not aid or "${" in gid or "${" in aid:
                    reasons.append(f"maven_pom_unresolvable_coordinate_for_property:{prop_name}")
                    continue
                if chain[-1] == "dependency":
                    scope_val = _maven_child_text(item, "scope", ns)
                    type_val = _maven_child_text(item, "type", ns)
                    if (scope_val and scope_val.lower() == "import") or (type_val and type_val.lower() == "pom"):
                        reasons.append(f"maven_pom_bom_import_requires_review:{gid}:{aid}")
                        continue
                ov, nv = changed_props[prop_name]
                _record_coord(f"{gid}:{aid}", ov, nv)

    # Reject cross-classifier or duplicate-coordinate version skew when an inline bump only touched some entries.
    if inline_changes and affected_by_coord:
        for chain in coord_containers:
            for item in _iter_items(old_root, chain):
                gid = _maven_child_text(item, "groupId", ns)
                aid = _maven_child_text(item, "artifactId", ns)
                if not gid or not aid:
                    continue
                coord = f"{gid}:{aid}"
                if coord not in affected_by_coord:
                    continue
                if any(parent_old is item for parent_old, _, _, _ in inline_changes):
                    continue
                ver_text = _maven_child_text(item, "version", ns)
                if ver_text and ver_text != affected_by_coord[coord][1]:
                    if not (
                        (pm := MAVEN_PROP_REF_RE.fullmatch(ver_text))
                        and pm.group(1) in changed_props
                        and changed_props[pm.group(1)][1] == affected_by_coord[coord][1]
                    ):
                        reasons.append(f"maven_pom_partial_coordinate_update:{coord}")

    unreferenced_props = sorted(set(changed_props.keys()) - referenced_props)
    if unreferenced_props:
        reasons.append(f"maven_pom_unreferenced_property_changed:{','.join(unreferenced_props[:5])}")
    if not affected_by_coord and not reasons:
        reasons.append("maven_pom_no_dependency_version_change")
        return reasons, matched_declared

    declared_by_name: dict[str, list[DependencyChange]] = {}
    for dep in declared_deps:
        declared_by_name.setdefault(dep.name, []).append(dep)

    for coord, (old_ver, new_ver) in sorted(affected_by_coord.items()):
        if any(rx.search(coord) for rx in sensitive_res):
            reasons.append(f"maven_pom_sensitive_package_changed:{coord}")
        decls = declared_by_name.get(coord)
        if not decls:
            reasons.append(f"maven_pom_undeclared_dependency_changed:{coord}")
            continue
        if len(decls) != 1:
            reasons.append(f"maven_pom_ambiguous_declared_dependency:{coord}")
            continue
        decl = decls[0]
        if decl.version != new_ver:
            reasons.append(f"maven_pom_version_mismatch:{coord}:declared={decl.version}:actual={new_ver}")
            continue
        actual_type, delta_reasons = classify_version_delta(
            old_ver,
            new_ver,
            disallow_zero_major=disallow_zero_major,
            disallow_prerelease=disallow_prerelease,
            ecosystem="maven",
            allow_zero_major_patch=allow_zero_major_patch,
        )
        for dr_err in delta_reasons:
            reasons.append(f"maven_pom_{dr_err}:{coord}@{old_ver}->{new_ver}")
        if actual_type is None or actual_type not in allowed_update_types:
            reasons.append(f"maven_pom_disallowed_delta:{coord}:{old_ver}->{new_ver}:{actual_type}")
        elif actual_type != decl.update_type:
            reasons.append(
                f"maven_pom_update_type_mismatch:{coord}:declared={decl.update_type}:actual={actual_type}"
            )
        else:
            matched_declared.add(coord)

    return reasons, matched_declared


def _extract_workflow_triggers(doc: dict[Any, Any]) -> tuple[set[str] | None, str | None]:
    present = [k for k in ("on", True, "true") if k in doc]
    if len(present) > 1:
        return None, "workflow_duplicate_on_key"
    if not present:
        return None, "workflow_missing_triggers"
    raw_on = doc[present[0]]
    if isinstance(raw_on, str):
        return {raw_on}, None
    if isinstance(raw_on, list) and raw_on and all(isinstance(x, str) for x in raw_on):
        return set(raw_on), None
    if isinstance(raw_on, dict) and raw_on and all(isinstance(k, str) for k in raw_on.keys()):
        return set(raw_on.keys()), None
    return None, "workflow_invalid_triggers"


def _is_safe_permissions_map(
    perms: Any, allowed_write_keys: frozenset[str] = frozenset()
) -> bool:
    if not isinstance(perms, dict):
        return False
    for k, v in perms.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return False
        if v in SAFE_PERMISSION_VALUES:
            continue
        if v == "write" and k in allowed_write_keys:
            continue
        return False
    return True


def _is_safe_runner(job: dict[Any, Any]) -> bool:
    runs_on = job.get("runs-on")
    if isinstance(runs_on, str):
        if runs_on in APPROVED_HOSTED_RUNNERS:
            return True
        m = MATRIX_RUNNER_RE.fullmatch(runs_on)
        if not m:
            return False
        matrix = (job.get("strategy") or {}).get("matrix") if isinstance(job.get("strategy"), dict) else None
        if not isinstance(matrix, dict) or "include" in matrix:
            return False
        vals = matrix.get(m.group("key"))
        if not isinstance(vals, list) or not vals:
            return False
        return all(isinstance(v, str) and v in APPROVED_HOSTED_RUNNERS for v in vals)
    return False


def _yaml_contains_secret_expression(node: Any) -> bool:
    """Recursively inspect decoded YAML keys and scalar values for `${{ ... secrets ... }}`."""
    if isinstance(node, str):
        return any(SECRETS_TOKEN_RE.search(em.group("expr")) for em in EXPRESSION_RE.finditer(node))
    if isinstance(node, dict):
        return any(
            _yaml_contains_secret_expression(k) or _yaml_contains_secret_expression(v)
            for k, v in node.items()
        )
    if isinstance(node, list):
        return any(_yaml_contains_secret_expression(item) for item in node)
    return False


def verify_workflow_is_readonly_safe(
    doc: dict[Any, Any],
    raw_text: str = "",
    only_jobs: set[str] | None = None,
    allowed_job_write_permissions: frozenset[str] = frozenset(),
) -> list[str]:
    """Enforce that an allowlisted workflow (or its changed jobs) is secret-free, GitHub-hosted, and read-only (plus any policy-scoped job write keys)."""
    del raw_text  # Inspect decoded YAML AST, not raw text (catches YAML escape sequences & ignores comments).
    reasons: list[str] = []
    # Always reject secrets outside `jobs` (e.g. workflow-level `env:`), which every job inherits.
    non_job_doc = {k: v for k, v in doc.items() if k != "jobs"}
    if (only_jobs is None and _yaml_contains_secret_expression(doc)) or (
        only_jobs is not None and _yaml_contains_secret_expression(non_job_doc)
    ):
        reasons.append("workflow_references_secrets")

    triggers, trig_err = _extract_workflow_triggers(doc)
    if trig_err or triggers is None:
        reasons.append(trig_err or "workflow_invalid_triggers")
    else:
        disallowed = sorted(triggers - SAFE_WORKFLOW_TRIGGERS)
        if disallowed:
            reasons.append(f"workflow_privileged_triggers:{','.join(disallowed)}")

    if "permissions" not in doc or not _is_safe_permissions_map(doc.get("permissions")):
        reasons.append("workflow_top_permissions_not_readonly")

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        reasons.append("workflow_missing_jobs")
        return reasons

    for job_id, job in jobs.items():
        if only_jobs is not None and str(job_id) not in only_jobs:
            continue
        if not isinstance(job, dict):
            reasons.append(f"workflow_invalid_job:{job_id}")
            continue
        if only_jobs is not None and _yaml_contains_secret_expression(job):
            reasons.append("workflow_references_secrets")
        if "uses" in job:
            reasons.append(f"workflow_reusable_job_disallowed:{job_id}")
        if "environment" in job:
            reasons.append(f"workflow_environment_disallowed:{job_id}")
        if "permissions" in job and not _is_safe_permissions_map(
            job.get("permissions"), allowed_write_keys=allowed_job_write_permissions
        ):
            reasons.append(f"workflow_job_permissions_not_readonly:{job_id}")
        if not _is_safe_runner(job):
            reasons.append(f"workflow_unapproved_runner:{job_id}")
    return reasons


def _normalize_actions_workflow(
    doc: dict[Any, Any], uses_out: list[tuple[str, str]]
) -> dict[Any, Any]:
    """Normalize ONLY `jobs.<job_id>.uses` and `jobs.<job_id>.steps[*].uses`."""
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


def verify_workflow_uses_only_change(
    old_text: str,
    new_text: str,
    *,
    allowed_job_write_permissions: frozenset[str] = frozenset(),
) -> tuple[bool, str, list[WorkflowPinChange]]:
    """Verify a workflow is safe and ONLY updates SHA-pinned `uses:` on the same action repos."""
    try:
        old_doc = strict_yaml_load(old_text)
        new_doc = strict_yaml_load(new_text)
    except Exception as exc:
        return False, f"invalid_workflow_yaml:{type(exc).__name__}", []

    if not isinstance(old_doc, dict) or not isinstance(new_doc, dict):
        return False, "workflow_not_mapping", []

    old_uses: list[tuple[str, str]] = []
    new_uses: list[tuple[str, str]] = []
    old_norm = _normalize_actions_workflow(old_doc, old_uses)
    new_norm = _normalize_actions_workflow(new_doc, new_uses)
    if old_norm != new_norm or len(old_uses) != len(new_uses):
        return False, "workflow_structure_changed", []

    ast_changes: list[tuple[str, str, str, str, str]] = []  # (loc, action_ref, action_repo, old_sha, new_sha)
    expected_pairs: collections.Counter[tuple[str, str]] = collections.Counter()
    for (old_u, old_loc), (new_u, new_loc) in zip(old_uses, new_uses):
        if old_loc != new_loc:
            return False, "workflow_uses_location_changed", []
        if old_u == new_u:
            continue
        m_old = EXTERNAL_ACTION_RE.fullmatch(old_u)
        m_new = EXTERNAL_ACTION_RE.fullmatch(new_u)
        if not m_old or not m_new:
            return False, "workflow_unpinned_or_local_uses_changed", []
        if m_old.group("ref") != m_new.group("ref"):
            return False, f"workflow_action_repo_changed:{m_old.group('ref')}->{m_new.group('ref')}", []
        action_ref = m_old.group("ref")
        action_repo = "/".join(action_ref.split("/")[:2])
        ast_changes.append((old_loc, action_ref, action_repo, m_old.group("sha"), m_new.group("sha")))
        expected_pairs[(old_u, new_u)] += 1

    if not ast_changes:
        return False, "workflow_no_uses_sha_change", []

    changed_jobs = {
        loc.split(".")[1]
        for loc, *_ in ast_changes
        if loc.startswith("jobs.") and len(loc.split(".")) >= 2
    }
    # Workflows with policy-scoped job write permissions (e.g. codeql.yml) require whole-workflow validation.
    scoped_jobs = None if allowed_job_write_permissions else (changed_jobs or None)
    for label, doc, txt in (("old", old_doc, old_text), ("new", new_doc, new_text)):
        safety_errs = verify_workflow_is_readonly_safe(
            doc,
            txt,
            only_jobs=scoped_jobs,
            allowed_job_write_permissions=allowed_job_write_permissions,
        )
        if safety_errs:
            return False, f"{label}_{safety_errs[0]}", []

    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    if len(old_lines) != len(new_lines):
        return False, "workflow_line_count_changed", []

    line_changes_by_pair: dict[tuple[str, str], list[tuple[str | None, str | None]]] = {}
    actual_pairs: collections.Counter[tuple[str, str]] = collections.Counter()
    for old_line, new_line in zip(old_lines, new_lines):
        if old_line == new_line:
            continue
        old_body = old_line.rstrip("\r\n")
        new_body = new_line.rstrip("\r\n")
        if old_line[len(old_body) :] != new_line[len(new_body) :]:
            return False, "workflow_line_ending_changed", []
        mo = USES_LINE_RE.fullmatch(old_body)
        mn = USES_LINE_RE.fullmatch(new_body)
        if not mo or not mn:
            return False, "workflow_non_uses_line_changed", []
        if mo.group("prefix") != mn.group("prefix") or mo.group("quote") != mn.group("quote"):
            return False, "workflow_uses_formatting_changed", []
        pair = (mo.group("target"), mn.group("target"))
        actual_pairs[pair] += 1
        old_tag_m = COMMENT_TAG_RE.search(mo.group("comment") or "")
        new_tag_m = COMMENT_TAG_RE.search(mn.group("comment") or "")
        line_changes_by_pair.setdefault(pair, []).append(
            (old_tag_m.group("tag") if old_tag_m else None, new_tag_m.group("tag") if new_tag_m else None)
        )

    if actual_pairs != expected_pairs:
        return False, "workflow_uses_target_mismatch", []

    pin_changes: list[WorkflowPinChange] = []
    consumed_idx: dict[tuple[str, str], int] = {}
    for loc, action_ref, action_repo, old_sha, new_sha in ast_changes:
        pair = (f"{action_ref}@{old_sha}", f"{action_ref}@{new_sha}")
        idx = consumed_idx.get(pair, 0)
        consumed_idx[pair] = idx + 1
        old_tag, new_tag = line_changes_by_pair[pair][idx]
        pin_changes.append(
            WorkflowPinChange(
                location=loc,
                action_ref=action_ref,
                action_repo=action_repo,
                old_sha=old_sha,
                new_sha=new_sha,
                old_comment_tag=old_tag,
                new_comment_tag=new_tag,
            )
        )
    return True, "ok", pin_changes


def _resolve_upstream_tag_commit(
    client: GitHubClient, action_repo: str, tag: str
) -> str | None:
    """Resolve an upstream GitHub Action tag (lightweight or annotated) to its commit SHA."""
    try:
        ref = client.get_public_json(f"repos/{action_repo}/git/ref/tags/{quote(tag, safe='')}")
    except GitHubApiError as exc:
        if exc.status == 404:
            return None
        raise
    obj = ref.get("object") if isinstance(ref, dict) else None
    for _ in range(5):
        if not isinstance(obj, dict):
            return None
        otype = obj.get("type")
        osha = str(obj.get("sha", ""))
        if otype == "commit":
            return osha
        if otype == "tag" and osha:
            tag_obj = client.get_public_json(f"repos/{action_repo}/git/tags/{osha}")
            obj = tag_obj.get("object") if isinstance(tag_obj, dict) else None
            continue
        return None
    return None


def verify_action_pin_changes(
    client: GitHubClient,
    pin_changes: list[WorkflowPinChange],
    declared_deps: list[DependencyChange],
    allowed_update_types: set[str],
    disallow_zero_major: bool,
    disallow_prerelease: bool,
    allow_zero_major_patch: bool = False,
) -> tuple[list[str], set[str]]:
    """Bind workflow pin changes to declared dependencies and verified upstream release tags."""
    reasons: list[str] = []
    matched_declared: set[str] = set()
    declared_by_name: dict[str, list[DependencyChange]] = {}
    for dep in declared_deps:
        declared_by_name.setdefault(dep.name, []).append(dep)

    tag_cache: dict[tuple[str, str], str | None] = {}

    def _cached_resolve(action_repo: str, tag: str) -> str | None:
        key = (action_repo, tag)
        if key not in tag_cache:
            tag_cache[key] = _resolve_upstream_tag_commit(client, action_repo, tag)
        return tag_cache[key]

    for ch in pin_changes:
        decls = declared_by_name.get(ch.action_repo) or declared_by_name.get(ch.action_ref)
        if not decls:
            reasons.append(f"action_undeclared_change:{ch.action_ref}@{ch.location}")
            continue
        if len(decls) != 1:
            reasons.append(f"action_ambiguous_declared_dependency:{ch.action_repo}")
            continue
        decl = decls[0]

        # Verify comment tag (if present) agrees semantically with declared version.
        decl_tuple = parse_version_tuple(decl.version, allow_v_prefix=True, allow_two_part=True)
        if decl_tuple is None:
            reasons.append(f"action_invalid_declared_version:{ch.action_repo}@{decl.version}")
            continue
        if ch.new_comment_tag is not None:
            comment_tuple = parse_version_tuple(
                ch.new_comment_tag, allow_v_prefix=True, allow_two_part=True
            )
            if comment_tuple != decl_tuple:
                reasons.append(
                    f"action_comment_tag_mismatch:{ch.action_repo}:declared={decl.version}:comment={ch.new_comment_tag}"
                )
                continue

        # Verify new_sha matches ONLY the declared upstream release tag (never an arbitrary comment tag).
        new_tag_candidates = [decl.version]
        if not decl.version.startswith("v"):
            new_tag_candidates.insert(0, f"v{decl.version}")

        resolved_new_tag: str | None = None
        for cand in new_tag_candidates:
            try:
                sha = _cached_resolve(ch.action_repo, cand)
            except RateLimitError:
                raise
            except Exception as exc:
                reasons.append(f"action_upstream_lookup_failed:{ch.action_repo}:{type(exc).__name__}")
                resolved_new_tag = None
                break
            if sha == ch.new_sha:
                resolved_new_tag = cand
                break
        if resolved_new_tag is None:
            if not any(r.startswith(f"action_upstream_lookup_failed:{ch.action_repo}:") for r in reasons):
                reasons.append(f"action_new_sha_unverified:{ch.action_repo}@{decl.version}")
            continue

        # Verify old_sha matches the old version tag and compute actual SemVer delta from verified tags.
        if not ch.old_comment_tag:
            reasons.append(f"action_old_tag_missing:{ch.action_repo}@{ch.location}")
            continue
        try:
            old_tag_sha = _cached_resolve(ch.action_repo, ch.old_comment_tag)
        except RateLimitError:
            raise
        except Exception as exc:
            reasons.append(f"action_upstream_lookup_failed:{ch.action_repo}:{type(exc).__name__}")
            continue
        if old_tag_sha != ch.old_sha:
            reasons.append(f"action_old_sha_unverified:{ch.action_repo}@{ch.old_comment_tag}")
            continue

        actual_type, delta_reasons = classify_version_delta(
            ch.old_comment_tag,
            resolved_new_tag,
            disallow_zero_major=disallow_zero_major,
            disallow_prerelease=disallow_prerelease,
            ecosystem="github_actions",
            allow_zero_major_patch=allow_zero_major_patch,
        )
        for dr in delta_reasons:
            reasons.append(f"action_{dr}:{ch.action_repo}:{ch.old_comment_tag}->{resolved_new_tag}")
        if actual_type is None or actual_type not in allowed_update_types:
            reasons.append(
                f"action_disallowed_delta:{ch.action_repo}:{ch.old_comment_tag}->{resolved_new_tag}:{actual_type}"
            )
        elif actual_type != decl.update_type:
            reasons.append(
                f"action_update_type_mismatch:{ch.action_repo}:declared={decl.update_type}:actual={actual_type}"
            )
        else:
            matched_declared.add(decl.name)

    return reasons, matched_declared


def build_clean_squash_message(
    pr_number: int, ecosystem: str, deps: list[DependencyChange]
) -> tuple[str, str]:
    """Generate a deterministic, trailer-free squash title and body compliant with main-policy."""
    if not deps:
        raise ValueError("Cannot build squash message without parsed dependencies")
    for dep in deps:
        for field in (dep.name, dep.version, dep.update_type):
            if "\n" in field or "\r" in field:
                raise ValueError("Dependency metadata field cannot contain newlines")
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


class VetArtifactValidationError(ValueError):
    """Raised when a verify-vet imports.lock artifact fails strict integrity or schema checks."""


def verify_vet_imports_artifact(
    zip_bytes: bytes,
    expected_checked_merge_sha: str,
    allowed_store_paths: list[str],
    expected_manifest_sha: str,
) -> tuple[tuple[str, bytes], ...]:
    """Strictly validate a read-only `verify-vet` imports.lock artifact zip in memory."""
    if not SHA256_RE.fullmatch(expected_manifest_sha):
        raise VetArtifactValidationError("invalid_expected_manifest_sha")
    if len(zip_bytes) > VET_ARTIFACT_MAX_ZIP_BYTES:
        raise VetArtifactValidationError("zip_oversized")
    allowed_imports = {f"{store}/imports.lock" for store in allowed_store_paths}
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise VetArtifactValidationError("bad_zip") from exc

    with zf:
        all_infos = zf.infolist()
        if len(all_infos) > VET_ARTIFACT_MAX_FILES:
            raise VetArtifactValidationError("too_many_files")
        total_uncompressed = 0
        members: dict[str, bytes] = {}
        seen_names: set[str] = set()
        for info in all_infos:
            raw_name = info.filename
            if "\\" in raw_name or raw_name.startswith("/"):
                raise VetArtifactValidationError(f"unsafe_member_path:{raw_name}")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise VetArtifactValidationError(f"unsupported_compression:{info.compress_type}")
            norm_name = raw_name.rstrip("/") if info.is_dir() else raw_name
            if not norm_name or any(seg in ("", ".", "..") for seg in norm_name.split("/")):
                raise VetArtifactValidationError(f"unsafe_member_path:{raw_name}")
            if raw_name in seen_names:
                raise VetArtifactValidationError(f"duplicate_member:{raw_name}")
            seen_names.add(raw_name)
            mode = info.external_attr >> 16
            fmt = stat.S_IFMT(mode)
            if fmt == stat.S_IFLNK:
                raise VetArtifactValidationError(f"symlink_member:{raw_name}")
            if info.is_dir():
                if fmt not in (0, stat.S_IFDIR):
                    raise VetArtifactValidationError(f"special_member:{raw_name}")
                continue
            if fmt not in (0, stat.S_IFREG):
                raise VetArtifactValidationError(f"special_member:{raw_name}")
            remaining = VET_ARTIFACT_MAX_UNCOMPRESSED_BYTES - total_uncompressed
            if remaining < 0:
                raise VetArtifactValidationError("uncompressed_oversized")
            with zf.open(info, "r") as stream:
                raw = stream.read(remaining + 1)
            if len(raw) > remaining:
                raise VetArtifactValidationError("uncompressed_oversized")
            total_uncompressed += len(raw)
            members[raw_name] = raw

    if "manifest.json" not in members:
        raise VetArtifactValidationError("missing_manifest")
    manifest_raw = members["manifest.json"]
    if hashlib.sha256(manifest_raw).hexdigest() != expected_manifest_sha:
        raise VetArtifactValidationError("manifest_digest_mismatch")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except Exception as exc:
        raise VetArtifactValidationError("invalid_manifest_json") from exc

    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise VetArtifactValidationError("invalid_manifest_schema")
    if manifest.get("checked_merge_sha") != expected_checked_merge_sha:
        raise VetArtifactValidationError("checked_merge_sha_mismatch")
    files_map = manifest.get("files")
    if not isinstance(files_map, dict):
        raise VetArtifactValidationError("invalid_manifest_files")

    expected_members = {"manifest.json"} | set(files_map.keys())
    if set(members.keys()) != expected_members:
        raise VetArtifactValidationError("member_set_mismatch")

    validated: list[tuple[str, bytes]] = []
    for rel in sorted(files_map.keys()):
        expected_sha = files_map[rel]
        if not isinstance(rel, str) or rel not in allowed_imports:
            raise VetArtifactValidationError(f"disallowed_import_path:{rel}")
        if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha):
            raise VetArtifactValidationError(f"invalid_digest:{rel}")
        raw = members[rel]
        if hashlib.sha256(raw).hexdigest() != expected_sha:
            raise VetArtifactValidationError(f"digest_mismatch:{rel}")
        try:
            doc = tomllib.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise VetArtifactValidationError(f"invalid_imports_toml:{rel}") from exc
        if not isinstance(doc, dict) or not set(doc.keys()).issubset({"audits", "publisher"}):
            raise VetArtifactValidationError(f"unexpected_imports_keys:{rel}")
        validated.append((rel, raw))
    return tuple(validated)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _is_allowed_artifact_redirect(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host:
        return False
    return any(host.endswith(suffix) and len(host) > len(suffix) for suffix in VET_ARTIFACT_ALLOWED_HOSTS)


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
    checked_base_sha: str | None = None
    checked_merge_sha: str | None = None
    head_ref: str = ""
    verifier_workflow_id: int | None = None
    verifier_run_id: int | None = None
    verifier_run_attempt: int | None = None
    commit_date: str | None = None
    deps: tuple[DependencyChange, ...] = ()
    existing_labels: tuple[str, ...] = ()
    vet_imports_files: tuple[tuple[str, bytes], ...] = ()
    branch_update_commits: int = 0
    applied_action: str | None = None


@dataclasses.dataclass(frozen=True)
class ApplyOutcome:
    result: EvaluationResult
    merge_consumed: bool = False
    halt_repo: bool = False
    error: str | None = None


class GitHubClient(Protocol):
    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any: ...
    def get_public_json(self, path: str) -> Any: ...
    def paginate(self, path: str, max_pages: int = 20) -> list[Any]: ...
    def paginate_envelope(self, path: str, key: str, max_pages: int = 20) -> list[Any]: ...
    def get_tree_blob_text(self, repo: str, commit_sha: str, file_path: str) -> tuple[str, str, str]: ...
    def get_tree_entry_sha(
        self, repo: str, commit_sha: str, entry_path: str, *, expected_type: str | None = None
    ) -> str | None: ...
    def get_crate_version_published_at(self, crate: str, version: str) -> dt.datetime | None: ...
    def download_artifact_zip(self, repo: str, artifact_id: int) -> bytes: ...
    def create_commit_on_branch(
        self,
        repo: str,
        branch: str,
        expected_head_oid: str,
        headline: str,
        additions: list[tuple[str, bytes]],
    ) -> str: ...
    def request_json(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any: ...


def _parse_http_response(raw: str) -> tuple[int | None, dict[str, str], str]:
    """Parse `gh api -i` output into `(status_code, lowercased_headers, body)`."""
    sep = "\r\n\r\n" if "\r\n\r\n" in raw else "\n\n"
    if sep not in raw:
        return None, {}, raw
    header_block, body = raw.split(sep, 1)
    # Handle possible 100 Continue / proxy header blocks.
    while body.startswith("HTTP/"):
        if sep not in body:
            break
        header_block, body = body.split(sep, 1)
    lines = header_block.splitlines()
    status: int | None = None
    headers: dict[str, str] = {}
    if lines:
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


class GhCliClient:
    """GitHub REST API client backed by `gh api -i` with timeouts, pagination, and rate-limit handling."""

    def __init__(
        self,
        *,
        public_token: str | None = None,
        timeout_s: int = 30,
        max_get_retries: int = 3,
        max_retry_sleep_s: int = 30,
    ) -> None:
        self._public_token = public_token if public_token is not None else os.environ.get("PUBLIC_GH_TOKEN")
        self._timeout_s = timeout_s
        self._max_get_retries = max_get_retries
        self._max_retry_sleep_s = max_retry_sleep_s
        self._commit_tree_cache: dict[tuple[str, str], str] = {}
        self._tree_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._crates_io_cache: dict[tuple[str, str], dt.datetime | None] = {}

    def _run_api(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
        use_public_token: bool = False,
    ) -> tuple[int, dict[str, str], Any]:
        cmd = ["gh", "api", "-i", "--method", method, path]
        if params:
            for k, v in params.items():
                cmd.extend(["-f", f"{k}={v}"])
        stdin_data: str | None = None
        if payload is not None:
            cmd.extend(["--input", "-"])
            stdin_data = json.dumps(payload)

        env = os.environ.copy()
        if use_public_token and self._public_token:
            env["GH_TOKEN"] = self._public_token

        attempts = self._max_get_retries if method == "GET" else 1
        for attempt in range(1, attempts + 1):
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                capture_output=True,
                text=True,
                check=False,
                timeout=self._timeout_s,
                env=env,
            )
            status, headers, body = _parse_http_response(proc.stdout)
            retry_after = int(headers["retry-after"]) if headers.get("retry-after", "").isdigit() else None
            rl_rem = (
                int(headers["x-ratelimit-remaining"])
                if headers.get("x-ratelimit-remaining", "").isdigit()
                else None
            )
            rl_reset = (
                int(headers["x-ratelimit-reset"])
                if headers.get("x-ratelimit-reset", "").isdigit()
                else None
            )

            parsed_body: Any = None
            if body.strip():
                try:
                    parsed_body = json.loads(body)
                except json.JSONDecodeError:
                    parsed_body = None

            if proc.returncode == 0 and (status is None or 200 <= status < 300):
                return status or 200, headers, parsed_body

            err_msg = proc.stderr.strip()
            err_list: list[dict[str, Any]] = []
            if isinstance(parsed_body, dict):
                if isinstance(parsed_body.get("message"), str):
                    err_msg = parsed_body["message"]
                if isinstance(parsed_body.get("errors"), list):
                    err_list = [e for e in parsed_body["errors"] if isinstance(e, dict)]

            is_rate_limit = status == 429 or (
                status == 403 and (rl_rem == 0 or retry_after is not None or "rate limit" in err_msg.lower())
            )
            is_transient_5xx = status in (500, 502, 503, 504)
            if method == "GET" and (is_transient_5xx or is_rate_limit) and attempt < attempts:
                delay: int | None = None
                if is_transient_5xx:
                    delay = min(2**attempt, self._max_retry_sleep_s)
                elif retry_after is not None:
                    delay = retry_after
                elif rl_rem == 0 and rl_reset is not None:
                    # Primary rate limit: GitHub requires waiting until X-RateLimit-Reset.
                    delay = max(1, rl_reset - int(time.time()))
                else:
                    # Secondary rate limit without Retry-After: GitHub recommends >= 60s wait.
                    delay = 60
                if delay is not None and delay <= self._max_retry_sleep_s:
                    time.sleep(delay)
                    continue

            err_cls = RateLimitError if is_rate_limit else GitHubApiError
            raise err_cls(
                method,
                path,
                status,
                err_msg,
                errors=err_list,
                retry_after=retry_after,
                rate_limit_remaining=rl_rem,
                rate_limit_reset=rl_reset,
            )
        raise RuntimeError("Unreachable API retry termination")

    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any:
        _, _, data = self._run_api("GET", path, params=params)
        return data

    def get_public_json(self, path: str) -> Any:
        _, _, data = self._run_api("GET", path, use_public_token=True)
        return data

    def paginate(self, path: str, max_pages: int = 20) -> list[Any]:
        items: list[Any] = []
        sep = "&" if "?" in path else "?"
        next_url: str | None = f"{path}{sep}per_page=100&page=1"
        pages = 0
        while next_url is not None:
            pages += 1
            if pages > max_pages:
                raise PaginationLimitError(f"Exceeded max_pages={max_pages} paginating {path}")
            _, headers, data = self._run_api("GET", next_url)
            if not isinstance(data, list):
                raise RuntimeError(f"Expected list response for {path}, got {type(data).__name__}")
            items.extend(data)
            link = headers.get("link", "")
            m = NEXT_LINK_RE.search(link)
            next_url = m.group(1) if m else None
        return items

    def paginate_envelope(self, path: str, key: str, max_pages: int = 20) -> list[Any]:
        items: list[Any] = []
        sep = "&" if "?" in path else "?"
        next_url: str | None = f"{path}{sep}per_page=100&page=1"
        pages = 0
        reported_total: int | None = None
        while next_url is not None:
            pages += 1
            if pages > max_pages:
                raise PaginationLimitError(f"Exceeded max_pages={max_pages} paginating {path}[{key}]")
            _, headers, data = self._run_api("GET", next_url)
            if not isinstance(data, dict) or not isinstance(data.get(key), list):
                raise RuntimeError(f"Expected object envelope with list {key!r} for {path}")
            if type(data.get("total_count")) is int:
                reported_total = int(data["total_count"])
            items.extend(data[key])
            link = headers.get("link", "")
            m = NEXT_LINK_RE.search(link)
            next_url = m.group(1) if m else None
        if reported_total is not None and len(items) < reported_total:
            raise PaginationLimitError(
                f"Incomplete envelope for {path}[{key}]: received {len(items)} of total_count={reported_total}"
            )
        return items

    def _resolve_tree_entry(self, repo: str, commit_sha: str, entry_path: str) -> dict[str, Any] | None:
        """Walk Git trees directly (never following symlinks) and return the final tree entry, or None if absent."""
        parts = [p for p in entry_path.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise RuntimeError(f"Unsafe file path for Git tree lookup: {entry_path!r}")
        commit_key = (repo, commit_sha)
        tree_sha = self._commit_tree_cache.get(commit_key)
        if not tree_sha:
            commit_obj = self.get_json(f"repos/{repo}/git/commits/{commit_sha}")
            tree_sha = str((commit_obj.get("tree") or {}).get("sha", ""))
            if not tree_sha:
                raise RuntimeError(f"Commit {repo}@{commit_sha} missing tree SHA")
            self._commit_tree_cache[commit_key] = tree_sha

        for idx, segment in enumerate(parts):
            cache_key = (repo, tree_sha)
            entries = self._tree_cache.get(cache_key)
            if entries is None:
                tree_resp = self.get_json(f"repos/{repo}/git/trees/{tree_sha}")
                if not isinstance(tree_resp, dict) or tree_resp.get("truncated") is True:
                    raise RuntimeError(f"Git tree {repo}@{tree_sha} truncated or invalid")
                entries = [e for e in (tree_resp.get("tree") or []) if isinstance(e, dict)]
                self._tree_cache[cache_key] = entries

            match = next((e for e in entries if e.get("path") == segment), None)
            if match is None:
                return None
            if idx < len(parts) - 1:
                if match.get("type") != "tree":
                    raise RuntimeError(
                        f"Non-directory segment {segment!r} ({match.get('type')}) in {repo}:{entry_path}@{commit_sha}"
                    )
                tree_sha = str(match.get("sha", ""))
                continue
            return match
        return None

    def get_tree_entry_sha(
        self, repo: str, commit_sha: str, entry_path: str, *, expected_type: str | None = None
    ) -> str | None:
        """Return the Git tree or blob SHA for `entry_path` at `commit_sha`, or None if absent."""
        match = self._resolve_tree_entry(repo, commit_sha, entry_path)
        if match is None:
            return None
        if expected_type == "tree" and (match.get("type") != "tree" or match.get("mode") != "040000"):
            raise RuntimeError(
                f"Expected directory tree for {repo}:{entry_path}@{commit_sha}, "
                f"got type={match.get('type')!r} mode={match.get('mode')!r}"
            )
        if expected_type is not None and match.get("type") != expected_type:
            raise RuntimeError(
                f"Expected {expected_type!r} for {repo}:{entry_path}@{commit_sha}, got {match.get('type')!r}"
            )
        sha = str(match.get("sha", ""))
        return sha or None

    def get_tree_blob_text(self, repo: str, commit_sha: str, file_path: str) -> tuple[str, str, str]:
        """Walk Git trees directly (never following symlinks) and return `(mode, blob_sha, text)`."""
        match = self._resolve_tree_entry(repo, commit_sha, file_path)
        if match is None:
            raise RuntimeError(f"Path {file_path!r} not found in {repo}@{commit_sha}")
        entry_type = str(match.get("type", ""))
        entry_mode = str(match.get("mode", ""))
        blob_sha = str(match.get("sha", ""))
        if entry_type != "blob" or entry_mode != "100644":
            raise RuntimeError(
                f"Disallowed Git tree entry for {repo}:{file_path}@{commit_sha}: "
                f"type={entry_type!r} mode={entry_mode!r}"
            )
        blob_resp = self.get_json(f"repos/{repo}/git/blobs/{blob_sha}")
        if not isinstance(blob_resp, dict) or blob_resp.get("encoding") != "base64":
            raise RuntimeError(f"Unexpected Git blob payload for {repo}@{blob_sha}")
        text = base64.b64decode(blob_resp["content"]).decode("utf-8")
        return entry_mode, blob_sha, text

    def get_crate_version_published_at(self, crate: str, version: str) -> dt.datetime | None:
        """Return UTC publication timestamp of `crate@version` on crates.io, or None if not found."""
        if not CRATE_NAME_RE.fullmatch(crate) or not CRATE_VER_RE.fullmatch(version):
            return None
        cache_key = (crate, version)
        if cache_key in self._crates_io_cache:
            return self._crates_io_cache[cache_key]
        url = f"{CRATES_IO_API_BASE}/{quote(crate, safe='')}/{quote(version, safe='')}"
        req = Request(url, headers={"User-Agent": CRATES_IO_USER_AGENT, "Accept": "application/json"})
        try:
            with urlopen(req, timeout=self._timeout_s) as resp:
                raw = resp.read(262_144)
        except HTTPError as exc:
            code = exc.code
            exc.close()
            if code == 404:
                self._crates_io_cache[cache_key] = None
                return None
            raise CratesIoLookupError(f"crates.io HTTP {code} for {crate}@{version}") from exc
        except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise CratesIoLookupError(f"crates.io lookup failed for {crate}@{version}: {exc}") from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise CratesIoLookupError(f"crates.io invalid JSON for {crate}@{version}") from exc
        ver_obj = payload.get("version") if isinstance(payload, dict) else None
        created = ver_obj.get("created_at") if isinstance(ver_obj, dict) else None
        parsed = _parse_iso_utc(created if isinstance(created, str) else None)
        if parsed is None or parsed.tzinfo is None:
            raise CratesIoLookupError(f"crates.io missing/naive created_at for {crate}@{version}")
        parsed = parsed.astimezone(dt.timezone.utc)
        self._crates_io_cache[cache_key] = parsed
        return parsed

    def download_artifact_zip(self, repo: str, artifact_id: int) -> bytes:
        """Download a GitHub Actions artifact ZIP without leaking Authorization on redirects."""
        token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
        if not token:
            raise GitHubApiError("GET", f"repos/{repo}/actions/artifacts/{artifact_id}/zip", None, "missing GH_TOKEN")
        api_path = f"repos/{repo}/actions/artifacts/{artifact_id}/zip"
        opener = build_opener(_NoRedirectHandler())
        req = Request(
            f"https://api.github.com/{api_path}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": CRATES_IO_USER_AGENT,
            },
        )
        redirect_url: str | None = None
        try:
            with opener.open(req, timeout=self._timeout_s) as resp:
                data = resp.read(VET_ARTIFACT_MAX_ZIP_BYTES + 1)
                if len(data) > VET_ARTIFACT_MAX_ZIP_BYTES:
                    raise VetArtifactValidationError("zip_oversized")
                return data
        except HTTPError as exc:
            code = exc.code
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            exc.close()
            if code in (301, 302, 303, 307, 308):
                redirect_url = hdrs.get("location")
            else:
                rl_rem = int(hdrs["x-ratelimit-remaining"]) if hdrs.get("x-ratelimit-remaining", "").isdigit() else None
                retry_after = int(hdrs["retry-after"]) if hdrs.get("retry-after", "").isdigit() else None
                is_rl = code == 429 or (code == 403 and (rl_rem == 0 or retry_after is not None))
                err_cls = RateLimitError if is_rl else GitHubApiError
                raise err_cls("GET", api_path, code, f"artifact download HTTP {code}") from exc
        except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise GitHubApiError("GET", api_path, None, f"artifact redirect network error: {exc}") from exc

        if not redirect_url or not _is_allowed_artifact_redirect(redirect_url):
            raise VetArtifactValidationError("disallowed_artifact_redirect")
        blob_req = Request(redirect_url, headers={"User-Agent": CRATES_IO_USER_AGENT})
        try:
            with opener.open(blob_req, timeout=self._timeout_s) as resp:
                if resp.status != 200:
                    raise GitHubApiError("GET", api_path, resp.status, f"artifact blob HTTP {resp.status}")
                data = resp.read(VET_ARTIFACT_MAX_ZIP_BYTES + 1)
        except HTTPError as exc:
            code = exc.code
            exc.close()
            raise GitHubApiError("GET", api_path, code, f"artifact blob HTTP {code}") from exc
        except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise GitHubApiError("GET", api_path, None, f"artifact blob network error: {exc}") from exc
        if len(data) > VET_ARTIFACT_MAX_ZIP_BYTES:
            raise VetArtifactValidationError("zip_oversized")
        return data

    def create_commit_on_branch(
        self,
        repo: str,
        branch: str,
        expected_head_oid: str,
        headline: str,
        additions: list[tuple[str, bytes]],
    ) -> str:
        """Create a GitHub-signed commit atomically via GraphQL CAS (`expectedHeadOid`)."""
        payload = {
            "query": CREATE_COMMIT_ON_BRANCH_MUTATION,
            "variables": {
                "input": {
                    "branch": {
                        "repositoryNameWithOwner": repo,
                        "branchName": branch,
                    },
                    "expectedHeadOid": expected_head_oid,
                    "message": {"headline": headline},
                    "fileChanges": {
                        "additions": [
                            {"path": path, "contents": base64.b64encode(raw).decode("ascii")}
                            for path, raw in additions
                        ]
                    },
                }
            },
        }
        _, _, data = self._run_api("POST", "graphql", payload=payload)
        if not isinstance(data, dict):
            raise RuntimeError("GraphQL createCommitOnBranch returned non-object response")
        if data.get("errors"):
            raise RuntimeError(f"GraphQL createCommitOnBranch errors: {data['errors']}")
        oid = (
            ((data.get("data") or {}).get("createCommitOnBranch") or {}).get("commit") or {}
        ).get("oid")
        if not isinstance(oid, str) or not oid:
            raise RuntimeError(f"GraphQL createCommitOnBranch missing commit oid: {data!r}")
        return oid

    def request_json(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        _, _, data = self._run_api(method, path, payload=payload)
        return data


def _match_ecosystem(
    branch: str, ecosystems: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    for eco_name, eco_cfg in ecosystems.items():
        prefix = eco_cfg.get("branch_prefix", "")
        if prefix and branch.startswith(prefix):
            return eco_name, eco_cfg
    return None, None


def _parse_iso_utc(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _check_pr_invariants(
    policy: dict[str, Any],
    repo: str,
    pr: dict[str, Any],
    live_main_sha: str,
) -> tuple[
    list[str],
    list[str],
    str | None,
    dict[str, Any] | None,
    tuple[str, ...],
]:
    """Check core PR identity, branch, repo, SHA format, and human hold invariants."""
    repo_cfg = policy["repositories"][repo]
    default_branch = str(repo_cfg["default_branch"])
    sha_re = sha_regex_for_format(repo_cfg["object_format"])
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    head_sha = str(head.get("sha", ""))
    base_sha = str(base.get("sha", ""))
    head_ref = str(head.get("ref", ""))
    base_ref = str(base.get("ref", ""))
    user = pr.get("user") or {}
    raw_labels = tuple(sorted(str(lbl.get("name", "")) for lbl in pr.get("labels") or []))

    ineligible: list[str] = []
    if pr.get("state") != "open":
        ineligible.append("pr_not_open")
    if pr.get("draft"):
        ineligible.append("pr_is_draft")
    if base_ref != default_branch:
        ineligible.append(f"wrong_base_branch:{base_ref}")
    base_repo_name = (base.get("repo") or {}).get("full_name")
    if base_repo_name is not None and base_repo_name != repo:
        ineligible.append(f"mismatched_base_repo:{base_repo_name}")
    if (head.get("repo") or {}).get("full_name") != repo:
        ineligible.append("fork_or_mismatched_head_repo")
    if user.get("id") != policy["dependabot_bot_id"] or user.get("login") != policy["dependabot_login"]:
        ineligible.append(f"non_dependabot_author:{user.get('login')}")
    eco_name, eco_cfg = _match_ecosystem(head_ref, repo_cfg["ecosystems"])
    if eco_cfg is None:
        ineligible.append(f"unconfigured_branch_prefix:{head_ref}")
    if not sha_re.fullmatch(head_sha) or not sha_re.fullmatch(live_main_sha) or not sha_re.fullmatch(base_sha):
        ineligible.append("invalid_commit_sha_format")

    review_holds: list[str] = []
    lower_labels = {lbl.casefold() for lbl in raw_labels}
    hold_labels = sorted(lower_labels & HUMAN_HOLD_LABELS)
    if hold_labels:
        review_holds.append(f"human_hold_label:{','.join(hold_labels)}")

    return ineligible, review_holds, eco_name, eco_cfg, raw_labels


def _select_latest_verifier_run(
    runs: list[dict[str, Any]],
    repo: str,
    head_ref: str,
    head_sha: str,
    pr_number: int,
) -> dict[str, Any] | None:
    matching: list[dict[str, Any]] = []
    for r in runs:
        if (
            (r.get("head_repository") or {}).get("full_name") != repo
            or r.get("head_branch") != head_ref
            or r.get("head_sha") != head_sha
            or r.get("event") != "pull_request"
        ):
            continue
        prs = r.get("pull_requests")
        if isinstance(prs, list) and prs:
            pr_nums = {int(p["number"]) for p in prs if isinstance(p, dict) and "number" in p}
            if pr_number not in pr_nums:
                continue
        matching.append(r)
    matching.sort(key=lambda r: (int(r.get("run_number", 0)), int(r.get("id", 0))), reverse=True)
    return matching[0] if matching else None


def evaluate_pr(
    client: GitHubClient,
    policy: dict[str, Any],
    repo: str,
    pr: dict[str, Any],
    live_main_sha: str,
    workflow_ids_by_path: dict[str, int],
    *,
    now_utc: dt.datetime | None = None,
    mergeable_retry_delay_s: float = 2.0,
) -> EvaluationResult:
    """Evaluate one PR against all provenance, file/blob, metadata, and CI invariants."""
    repo_cfg = policy["repositories"][repo]
    default_branch = str(repo_cfg["default_branch"])
    object_format = str(repo_cfg["object_format"])
    pr_number = int(pr["number"])
    pr_url = str(pr.get("html_url", ""))
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    head_sha = str(head.get("sha", ""))
    base_sha = str(base.get("sha", ""))
    head_ref = str(head.get("ref", ""))

    # 1. Core PR invariants (same-repo, open, non-draft, main branch, dependabot[bot]).
    (
        ineligible_reasons,
        hold_reasons,
        eco_name,
        eco_cfg,
        raw_labels,
    ) = _check_pr_invariants(policy, repo, pr, live_main_sha)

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
            existing_labels=raw_labels,
        )

    assert eco_name is not None and eco_cfg is not None
    unknown_reasons: list[str] = []
    blocked_reasons: list[str] = []
    review_reasons: list[str] = list(hold_reasons)
    waiting_reasons: list[str] = []
    stale_reasons: list[str] = []
    failed_run_url: str | None = None
    sensitive_res = [re.compile(p) for p in policy["manual_review_package_patterns"]]
    allowed_types = set(policy["allowed_update_types"])
    disallow_zero_major = bool(policy["disallow_zero_major"])
    allow_zero_major_patch = bool(policy.get("allow_zero_major_patch", False))
    disallow_prerelease = bool(policy["disallow_prerelease"])
    parsed_deps: list[DependencyChange] = []
    commit_date: str | None = None
    dependabot_commit_date: str | None = None
    commit_parent_sha: str | None = None
    branch_update_commits = 0

    if base_sha != live_main_sha:
        stale_reasons.append(f"pr_base_behind_main:{base_sha[:12]}!={live_main_sha[:12]}")

    # 2. Mergeability with bounded retry for GitHub's asynchronous mergeable=null computation.
    mergeable = pr.get("mergeable")
    if mergeable is None:
        for _ in range(2):
            if mergeable_retry_delay_s > 0:
                time.sleep(mergeable_retry_delay_s)
            refreshed = client.get_json(f"repos/{repo}/pulls/{pr_number}")
            if isinstance(refreshed, dict):
                pr = refreshed
                # Re-validate PR invariants after refresh so newly added holds/retargeting/head changes are caught!
                (
                    ref_ineligible,
                    ref_holds,
                    ref_eco,
                    ref_eco_cfg,
                    raw_labels,
                ) = _check_pr_invariants(policy, repo, pr, live_main_sha)
                head = pr.get("head") or {}
                base = pr.get("base") or {}
                head_sha = str(head.get("sha", ""))
                base_sha = str(base.get("sha", ""))
                head_ref = str(head.get("ref", ""))
                if ref_ineligible:
                    return EvaluationResult(
                        repo=repo,
                        pr_number=pr_number,
                        pr_url=pr_url,
                        ecosystem=ref_eco,
                        head_sha=head_sha,
                        decision=Decision.INELIGIBLE,
                        reasons=tuple(ref_ineligible),
                        next_action="No privileged PR mutation",
                        existing_labels=raw_labels,
                    )
                assert ref_eco is not None and ref_eco_cfg is not None
                eco_name, eco_cfg = ref_eco, ref_eco_cfg
                for hr in ref_holds:
                    if hr not in review_reasons:
                        review_reasons.append(hr)
                stale_reasons = []
                if base_sha != live_main_sha:
                    stale_reasons.append(f"pr_base_behind_main:{base_sha[:12]}!={live_main_sha[:12]}")
                mergeable = pr.get("mergeable")
                if mergeable is not None:
                    break
    if mergeable is None:
        unknown_reasons.append("mergeable_state_unknown")
    elif mergeable is False:
        blocked_reasons.append("merge_conflict")

    # 3. Commit provenance (full paginated check, exact count, verified bot signature).
    expected_commits = int(pr.get("commits", -1))
    commits = client.paginate(f"repos/{repo}/pulls/{pr_number}/commits")
    recovered_vet_commit = False
    verified_multi_commit_chain = False
    configured_vet_imports = {
        f"{store}/imports.lock"
        for store in (eco_cfg.get("vet_store_paths") or ["supply-chain"])
    }
    max_branch_updates = int(policy.get("max_rebases_per_pr", 3))

    def _is_verified_dependabot_root(c0: dict[str, Any]) -> str | None:
        c0_author = c0.get("author") or {}
        c0_committer = c0.get("committer") or {}
        c0_ver = (c0.get("commit") or {}).get("verification") or {}
        c0_parents = c0.get("parents") or []
        if (
            c0_author.get("id") == policy["dependabot_bot_id"]
            and c0_author.get("login") == policy["dependabot_login"]
            and c0_committer.get("login") in policy["allowed_committer_logins"]
            and c0_ver.get("verified") is True
            and len(c0_parents) == 1
            and isinstance(c0_parents[0].get("sha"), str)
            and c0_parents[0]["sha"]
        ):
            return str(c0_parents[0]["sha"])
        return None

    def _is_verified_controller_base_merge(c: dict[str, Any], prev_sha: str) -> str | None:
        c_author = c.get("author") or {}
        c_committer = c.get("committer") or {}
        c_commit = c.get("commit") or {}
        c_ver = c_commit.get("verification") or {}
        c_parents = c.get("parents") or []
        first_line = str(c_commit.get("message", "")).splitlines()[0:1]
        expected_headline = f"Merge branch '{default_branch}' into {head_ref}"
        if (
            head_ref
            and c_author.get("login") == policy["app_bot_login"]
            and c_committer.get("login") in policy["allowed_committer_logins"]
            and c_ver.get("verified") is True
            and len(c_parents) == 2
            and c_parents[0].get("sha") == prev_sha
            and isinstance(c_parents[1].get("sha"), str)
            and c_parents[1]["sha"]
            and first_line == [expected_headline]
        ):
            return str(c_parents[1]["sha"])
        return None

    def _is_verified_interrupted_vet_commit(prev_commit: dict[str, Any], c_last: dict[str, Any]) -> bool:
        if eco_name != "cargo":
            return False
        c_author = c_last.get("author") or {}
        c_committer = c_last.get("committer") or {}
        c_commit = c_last.get("commit") or {}
        c_ver = c_commit.get("verification") or {}
        c_parents = c_last.get("parents") or []
        c_msg = str(c_commit.get("message", ""))
        if not (
            c_author.get("login") == policy["app_bot_login"]
            and c_committer.get("login") in policy["allowed_committer_logins"]
            and c_ver.get("verified") is True
            and len(c_parents) == 1
            and c_parents[0].get("sha") == prev_commit.get("sha")
            and c_msg.splitlines()[0:1] == [CONTROLLER_VET_COMMIT_HEADLINE]
        ):
            return False
        try:
            cmp_resp = client.get_json(f"repos/{repo}/compare/{prev_commit['sha']}...{c_last['sha']}")
        except RateLimitError:
            raise
        except Exception:
            cmp_resp = None
        cmp_files = cmp_resp.get("files") if isinstance(cmp_resp, dict) else None
        return bool(
            isinstance(cmp_files, list)
            and cmp_files
            and all(
                isinstance(cf, dict)
                and cf.get("status") == "modified"
                and str(cf.get("filename", "")) in configured_vet_imports
                for cf in cmp_files
            )
        )

    if expected_commits <= 0 or len(commits) != expected_commits:
        unknown_reasons.append(f"commit_count_mismatch:{len(commits)}!={expected_commits}")
    else:
        # Support strictly verified controller base-branch merge commits (`PUT /pulls/{n}/update-branch`)
        # and recognize an interrupted controller-created `[dependabot skip]` imports.lock commit.
        if expected_commits >= 2 and int(policy["max_commits_per_pr"]) == 1:
            root_parent_sha = _is_verified_dependabot_root(commits[0])
            if root_parent_sha is not None:
                tail_is_vet = _is_verified_interrupted_vet_commit(commits[-2], commits[-1])
                merge_slice = commits[1:-1] if tail_is_vet else commits[1:]
                if len(merge_slice) <= max_branch_updates:
                    prev_sha = str(commits[0].get("sha", ""))
                    last_merged_base: str | None = None
                    merges_ok = True
                    for mc in merge_slice:
                        merged_base = _is_verified_controller_base_merge(mc, prev_sha)
                        if merged_base is None:
                            merges_ok = False
                            break
                        last_merged_base = merged_base
                        prev_sha = str(mc.get("sha", ""))
                    if merges_ok:
                        verified_multi_commit_chain = True
                        branch_update_commits = len(merge_slice)
                        commit_parent_sha = last_merged_base or root_parent_sha
                        if tail_is_vet:
                            recovered_vet_commit = True
                            stale_reasons.append("recovered_interrupted_vet_imports_commit")

        if not verified_multi_commit_chain:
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
                elif idx == 0:
                    commit_parent_sha = str(parents[0].get("sha", "")) or None
        if commits[-1].get("sha") != head_sha:
            unknown_reasons.append("commit_chain_head_mismatch")
        first_committer = (commits[0].get("commit") or {}).get("committer") or {}
        if isinstance(first_committer.get("date"), str):
            dependabot_commit_date = first_committer["date"]
        last_committer = (commits[-1].get("commit") or {}).get("committer") or {}
        if isinstance(last_committer.get("date"), str):
            commit_date = last_committer["date"]

        first_msg = str((commits[0].get("commit") or {}).get("message", ""))
        deps, meta_err = parse_dependabot_metadata(first_msg)
        if meta_err or deps is None:
            review_reasons.append(meta_err or "missing_dependabot_metadata")
        else:
            parsed_deps = deps
            for dep in deps:
                if dep.update_type == "version-update:semver-major":
                    review_reasons.append(f"major_update:{dep.name}@{dep.version}")
                elif dep.update_type not in allowed_types:
                    review_reasons.append(f"update_type_not_allowed:{dep.name}:{dep.update_type}")
                for v_reason in classify_version(
                    dep.version,
                    disallow_zero_major=disallow_zero_major,
                    disallow_prerelease=disallow_prerelease,
                    ecosystem=eco_name,
                    update_type=dep.update_type,
                    allow_zero_major_patch=allow_zero_major_patch,
                ):
                    review_reasons.append(f"{v_reason}:{dep.name}@{dep.version}")
                if any(rx.search(dep.name) for rx in sensitive_res):
                    review_reasons.append(f"sensitive_package:{dep.name}")

    # 4. File allowlist + Git tree/blob delta verification against the PR's actual parent commit.
    # Also require commit_parent_sha == live_main_sha before ELIGIBLE so concurrent changes on main
    # (e.g. a workflow gaining write permissions) are never silently bypassed!
    if commit_parent_sha and commit_parent_sha != live_main_sha:
        stale_reasons.append(
            f"pr_commit_parent_behind_main:{commit_parent_sha[:12]}!={live_main_sha[:12]}"
        )
    compare_base_sha = commit_parent_sha or base_sha
    expected_files = int(pr.get("changed_files", -1))
    files = client.paginate(f"repos/{repo}/pulls/{pr_number}/files")
    matched_declared_deps: set[str] = set()
    inspected_ecosystems_blob = False
    cooldown_candidates: list[CargoCooldownDrift] = []
    cooldown_edge_mismatches: list[CargoCooldownEdgeMismatch] = []
    seen_names: set[str] = set()

    if expected_files <= 0 or len(files) != expected_files:
        unknown_reasons.append(f"file_count_mismatch:{len(files)}!={expected_files}")
    else:
        if expected_files > int(policy["max_files_per_pr"]):
            review_reasons.append(f"too_many_changed_files:{expected_files}")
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
                    try:
                        old_mode, _, old_blob = client.get_tree_blob_text(repo, compare_base_sha, fname)
                        new_mode, new_bsha, new_blob = client.get_tree_blob_text(repo, head_sha, fname)
                    except RateLimitError:
                        raise
                    except Exception as exc:
                        review_reasons.append(f"blob_verification_failed:{fname}:{type(exc).__name__}")
                        continue
                    if old_mode != "100644" or new_mode != "100644":
                        review_reasons.append(f"disallowed_git_mode:{fname}:{old_mode}->{new_mode}")
                        continue
                    if f.get("sha") and str(f.get("sha")) != new_bsha:
                        review_reasons.append(f"blob_sha_mismatch:{fname}")
                        continue
                    inspected_ecosystems_blob = True
                    extra_write_map = eco_cfg.get("allowed_workflow_write_permissions") or {}
                    allowed_job_writes = frozenset(extra_write_map.get(fname) or ())
                    ok, wf_reason, pin_changes = verify_workflow_uses_only_change(
                        old_blob, new_blob, allowed_job_write_permissions=allowed_job_writes
                    )
                    if not ok:
                        review_reasons.append(f"workflow_diff_rejected:{fname}:{wf_reason}")
                    else:
                        pin_reasons, matched = verify_action_pin_changes(
                            client,
                            pin_changes,
                            parsed_deps,
                            allowed_types,
                            disallow_zero_major,
                            disallow_prerelease,
                            allow_zero_major_patch=allow_zero_major_patch,
                        )
                        matched_declared_deps.update(matched)
                        for pr_r in pin_reasons:
                            review_reasons.append(f"{fname}:{pr_r}")
            else:
                patterns = [re.compile(p) for p in eco_cfg.get("allowed_file_patterns") or []]
                if recovered_vet_commit and fname in configured_vet_imports:
                    continue
                if not any(rx.fullmatch(fname) for rx in patterns):
                    review_reasons.append(f"file_outside_allowlist:{fname}")
                else:
                    try:
                        old_mode, _, old_blob = client.get_tree_blob_text(repo, compare_base_sha, fname)
                        new_mode, new_bsha, new_blob = client.get_tree_blob_text(repo, head_sha, fname)
                    except RateLimitError:
                        raise
                    except Exception as exc:
                        review_reasons.append(f"blob_verification_failed:{fname}:{type(exc).__name__}")
                        continue
                    if old_mode != "100644" or new_mode != "100644":
                        review_reasons.append(f"disallowed_git_mode:{fname}:{old_mode}->{new_mode}")
                        continue
                    if f.get("sha") and str(f.get("sha")) != new_bsha:
                        review_reasons.append(f"blob_sha_mismatch:{fname}")
                        continue
                    if eco_name == "cargo" and fname.endswith("Cargo.lock"):
                        inspected_ecosystems_blob = True
                        lock_reasons, matched = inspect_cargo_lock_delta(
                            old_blob,
                            new_blob,
                            parsed_deps,
                            sensitive_res,
                            allowed_types,
                            disallow_zero_major,
                            disallow_prerelease,
                            allow_zero_major_patch=allow_zero_major_patch,
                            cooldown_candidates=cooldown_candidates,
                            cooldown_edge_mismatches=cooldown_edge_mismatches,
                            file_path=fname,
                        )
                        matched_declared_deps.update(matched)
                        for lock_reason in lock_reasons:
                            review_reasons.append(f"{fname}:{lock_reason}")
                    elif eco_name == "gradle" and fname == "gradle/libs.versions.toml":
                        inspected_ecosystems_blob = True
                        grad_reasons, matched = inspect_gradle_catalog_delta(
                            old_blob,
                            new_blob,
                            parsed_deps,
                            sensitive_res,
                            allowed_types,
                            disallow_zero_major,
                            disallow_prerelease,
                            allow_zero_major_patch=allow_zero_major_patch,
                        )
                        matched_declared_deps.update(matched)
                        for grad_reason in grad_reasons:
                            review_reasons.append(f"{fname}:{grad_reason}")
                    elif eco_name == "maven" and fname == "pom.xml":
                        inspected_ecosystems_blob = True
                        maven_reasons, matched = inspect_maven_pom_delta(
                            old_blob,
                            new_blob,
                            parsed_deps,
                            sensitive_res,
                            allowed_types,
                            disallow_zero_major,
                            disallow_prerelease,
                            allow_zero_major_patch=allow_zero_major_patch,
                        )
                        matched_declared_deps.update(matched)
                        for maven_reason in maven_reasons:
                            review_reasons.append(f"{fname}:{maven_reason}")
                    else:
                        review_reasons.append(f"unverified_ecosystem_file:{eco_name}:{fname}")

        if inspected_ecosystems_blob and parsed_deps:
            unmatched = sorted({d.name for d in parsed_deps} - matched_declared_deps)
            if unmatched and not any(
                "version_mismatch" in r
                or "disallowed_delta" in r
                or "update_type_mismatch" in r
                or "unverified" in r
                for r in review_reasons
            ):
                review_reasons.append(f"declared_dependencies_unmatched_in_diff:{','.join(unmatched[:5])}")

    # 5. Independent CI verification check (always evaluated so failures are never masked).
    wf_path = str(eco_cfg["verifier_workflow_path"])
    wf_id = workflow_ids_by_path.get(wf_path)
    checked_base_sha: str | None = None
    checked_merge_sha: str | None = None
    latest_run_id: int | None = None
    latest_run_attempt: int | None = None
    latest_run_created_at: str | None = None
    latest_run_started_at: str | None = None
    earliest_failed_run_created_at: str | None = None
    if wf_id is None:
        blocked_reasons.append(f"verifier_workflow_missing:{wf_path}")
    else:
        runs = client.paginate_envelope(
            f"repos/{repo}/actions/workflows/{wf_id}/runs?event=pull_request&head_sha={head_sha}",
            "workflow_runs",
        )
        latest = _select_latest_verifier_run(runs, repo, head_ref, head_sha, pr_number)
        if latest is None:
            if mergeable is not False:
                waiting_reasons.append("verifier_run_not_started")
        else:
            status = str(latest.get("status", ""))
            conclusion = str(latest.get("conclusion") or "")
            run_id = int(latest["id"])
            run_attempt = int(latest.get("run_attempt", 1))
            latest_run_id = run_id
            latest_run_attempt = run_attempt
            raw_created = latest.get("created_at")
            if isinstance(raw_created, str) and raw_created:
                latest_run_created_at = raw_created
            raw_started = latest.get("run_started_at") or latest.get("created_at")
            if isinstance(raw_started, str) and raw_started:
                latest_run_started_at = raw_started
            run_url = str(latest.get("html_url", ""))
            if status != "completed":
                waiting_reasons.append(f"verifier_run_pending:{status}")
            elif conclusion != "success":
                setup_failure: str | None = None
                if conclusion in ("failure", "timed_out", "cancelled"):
                    try:
                        failed_jobs = client.paginate_envelope(
                            f"repos/{repo}/actions/runs/{run_id}/attempts/{run_attempt}/jobs",
                            "jobs",
                        )
                    except RateLimitError:
                        raise
                    except (GitHubApiError, PaginationLimitError):
                        failed_jobs = []
                    if failed_jobs:
                        required_jobs = set(eco_cfg["required_jobs"])
                        step_re = compile_step_sha_pattern(str(eco_cfg["step_sha_pattern"]), object_format)
                        setup_failure = _classify_setup_failure(failed_jobs, required_jobs, step_re)
                if setup_failure is not None:
                    waiting_reasons.append(setup_failure)
                    failed_run_url = run_url
                    matching_failed_times: list[dt.datetime] = []
                    for r_item in runs:
                        if (
                            _select_latest_verifier_run([r_item], repo, head_ref, head_sha, pr_number)
                            is not None
                            and r_item.get("status") == "completed"
                            and r_item.get("conclusion") in ("failure", "timed_out", "cancelled")
                        ):
                            ts_raw = r_item.get("created_at") or r_item.get("run_started_at")
                            ts_dt = _parse_iso_utc(ts_raw)
                            if ts_dt is not None:
                                matching_failed_times.append(ts_dt)
                    if matching_failed_times:
                        earliest_failed_run_created_at = min(matching_failed_times).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        )
                else:
                    blocked_reasons.append(f"verifier_run_{conclusion}")
                    failed_run_url = run_url
            else:
                jobs = client.paginate_envelope(
                    f"repos/{repo}/actions/runs/{run_id}/attempts/{run_attempt}/jobs",
                    "jobs",
                )
                required_jobs = set(eco_cfg["required_jobs"])
                step_re = compile_step_sha_pattern(str(eco_cfg["step_sha_pattern"]), object_format)
                job_shas: dict[str, set[str]] = {}
                job_counts: collections.Counter[str] = collections.Counter()
                vet_waiting = False
                vet_needs_local_details: list[str] = []
                vet_manifest_shas: set[str] = set()
                for job in jobs:
                    jname = str(job.get("name", ""))
                    if jname not in required_jobs:
                        continue
                    job_counts[jname] += 1
                    if job.get("conclusion") != "success":
                        blocked_reasons.append(f"required_job_not_success:{jname}:{job.get('conclusion')}")
                        failed_run_url = run_url
                        continue
                    shas_for_job: set[str] = set()
                    vet_step_skipped = False
                    for step in job.get("steps") or []:
                        step_conclusion = step.get("conclusion")
                        step_name = str(step.get("name", ""))
                        if jname == "verify-vet" and step_conclusion == "success":
                            nlm = VET_NEEDS_LOCAL_STEP_RE.fullmatch(step_name)
                            if nlm:
                                vet_needs_local_details.append(nlm.group("detail"))
                                continue
                        sm = step_re.fullmatch(step_name)
                        if not sm:
                            continue
                        manifest_val = sm.groupdict().get("manifest")
                        if step_conclusion == "success":
                            if jname != "verify-vet" and manifest_val is not None:
                                blocked_reasons.append(f"unexpected_manifest_on_non_vet_job:{jname}")
                                continue
                            shas_for_job.add(sm.group("sha"))
                            if jname == "verify-vet" and manifest_val is not None:
                                vet_manifest_shas.add(manifest_val)
                        elif jname == "verify-vet" and step_conclusion == "skipped":
                            vet_step_skipped = True
                    if jname == "verify-vet" and not shas_for_job and vet_step_skipped:
                        vet_waiting = True
                    job_shas[jname] = shas_for_job

                missing_jobs = sorted(required_jobs - set(job_shas.keys()))
                dup_jobs = sorted(j for j, cnt in job_counts.items() if cnt > 1)
                if dup_jobs:
                    blocked_reasons.append(f"duplicate_required_jobs:{','.join(dup_jobs)}")
                elif missing_jobs:
                    pre_onboarding_recovered = False
                    if (
                        eco_name == "cargo"
                        and missing_jobs == ["verify-vet"]
                        and not blocked_reasons
                    ):
                        other_jobs = sorted(j for j in required_jobs if j != "verify-vet")
                        if other_jobs and all(len(job_shas.get(j, set())) == 1 for j in other_jobs):
                            other_shas = {next(iter(job_shas[j])) for j in other_jobs}
                            if len(other_shas) == 1:
                                pre_merge_sha = next(iter(other_shas))
                                merge_commit = client.get_json(f"repos/{repo}/git/commits/{pre_merge_sha}")
                                parents = [str(p.get("sha", "")) for p in merge_commit.get("parents") or []]
                                if len(parents) == 2 and parents[1] == head_sha and parents[0] != live_main_sha:
                                    pre_base_sha = parents[0]
                                    configured_vet_stores = [
                                        str(p) for p in (eco_cfg.get("vet_store_paths") or ["supply-chain"])
                                    ]
                                    try:
                                        old_shas = [
                                            client.get_tree_entry_sha(repo, pre_base_sha, sp, expected_type="tree")
                                            for sp in configured_vet_stores
                                        ]
                                        new_shas = [
                                            client.get_tree_entry_sha(repo, live_main_sha, sp, expected_type="tree")
                                            for sp in configured_vet_stores
                                        ]
                                    except RateLimitError:
                                        raise
                                    except Exception as exc:
                                        unknown_reasons.append(
                                            f"pre_onboarding_vet_store_lookup_failed:{type(exc).__name__}"
                                        )
                                        pre_onboarding_recovered = True
                                    else:
                                        if all(s is not None for s in new_shas) and any(s is None for s in old_shas):
                                            checked_merge_sha = pre_merge_sha
                                            checked_base_sha = pre_base_sha
                                            stale_reasons.append("pre_onboarding_missing_verify_vet")
                                            pre_onboarding_recovered = True
                    if not pre_onboarding_recovered:
                        blocked_reasons.append(f"missing_required_jobs:{','.join(missing_jobs)}")
                else:
                    checked_jobs = (
                        sorted(j for j in required_jobs if j != "verify-vet")
                        if vet_waiting
                        else sorted(required_jobs)
                    )
                    bad_step_jobs = [j for j in checked_jobs if len(job_shas[j]) != 1]
                    all_job_shas = {next(iter(job_shas[j])) for j in checked_jobs if len(job_shas[j]) == 1}
                    if bad_step_jobs:
                        blocked_reasons.append(f"ambiguous_or_missing_job_step_sha:{','.join(bad_step_jobs)}")
                    elif len(all_job_shas) != (1 if checked_jobs else 0):
                        blocked_reasons.append(f"divergent_checked_sha_across_jobs:{len(all_job_shas)}")
                    else:
                        merge_parents_invalid = False
                        if all_job_shas:
                            checked_merge_sha = next(iter(all_job_shas))
                            pr_merge_commit_sha = pr.get("merge_commit_sha")
                            if not pr_merge_commit_sha:
                                unknown_reasons.append("pr_merge_commit_sha_missing")
                            elif str(pr_merge_commit_sha) != checked_merge_sha:
                                stale_reasons.append("checked_merge_sha_differs_from_pr_merge_commit")
                            merge_commit = client.get_json(f"repos/{repo}/git/commits/{checked_merge_sha}")
                            parents = [str(p.get("sha", "")) for p in merge_commit.get("parents") or []]
                            if len(parents) != 2 or parents[1] != head_sha:
                                merge_parents_invalid = True
                                blocked_reasons.append("checked_merge_parents_invalid")
                            else:
                                checked_base_sha = parents[0]
                                if checked_base_sha != live_main_sha:
                                    stale_reasons.append(
                                        f"stale_base:{checked_base_sha[:12]}!={live_main_sha[:12]}"
                                    )
                        if vet_waiting and not merge_parents_invalid:
                            if vet_needs_local_details:
                                review_reasons.append(
                                    f"needs_local_vet:{'; '.join(sorted(set(vet_needs_local_details)))}"
                                )
                            else:
                                waiting_reasons.append("waiting_for_vet")

    # 6. Pre-Eligible freshness confirmation: re-read default branch, full PR invariants, and runs.
    vet_imports_files: tuple[tuple[str, bytes], ...] = ()
    if not (blocked_reasons or unknown_reasons or review_reasons or waiting_reasons or stale_reasons):
        fresh_ref = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
        fresh_main_sha = str((fresh_ref.get("object") or {}).get("sha", ""))
        fresh_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
        (
            fresh_ineligible,
            fresh_holds,
            fresh_eco,
            _,
            raw_labels,
        ) = _check_pr_invariants(policy, repo, fresh_pr, fresh_main_sha)
        fresh_head_sha = str((fresh_pr.get("head") or {}).get("sha", ""))
        fresh_base_sha = str((fresh_pr.get("base") or {}).get("sha", ""))
        fresh_merge_sha = str(fresh_pr.get("merge_commit_sha") or "")

        if fresh_ineligible:
            return EvaluationResult(
                repo=repo,
                pr_number=pr_number,
                pr_url=pr_url,
                ecosystem=fresh_eco,
                head_sha=fresh_head_sha or head_sha,
                decision=Decision.INELIGIBLE,
                reasons=tuple(fresh_ineligible),
                next_action="No privileged PR mutation",
                existing_labels=raw_labels,
            )
        if fresh_holds:
            review_reasons.extend(fresh_holds)
        elif fresh_head_sha != head_sha:
            unknown_reasons.append("pr_head_changed_during_evaluation")
        elif fresh_main_sha != live_main_sha or fresh_base_sha != fresh_main_sha or checked_base_sha != fresh_main_sha:
            stale_reasons.append("main_advanced_during_evaluation")
        elif fresh_pr.get("mergeable") is not True:
            unknown_reasons.append("pr_state_changed_during_evaluation")
        elif checked_merge_sha and fresh_merge_sha != checked_merge_sha:
            stale_reasons.append("pr_merge_commit_changed_during_evaluation")
        elif wf_id is not None:
            fresh_runs = client.paginate_envelope(
                f"repos/{repo}/actions/workflows/{wf_id}/runs?event=pull_request&head_sha={head_sha}",
                "workflow_runs",
            )
            fresh_latest = _select_latest_verifier_run(fresh_runs, repo, head_ref, head_sha, pr_number)
            if (
                fresh_latest is None
                or int(fresh_latest["id"]) != latest_run_id
                or int(fresh_latest.get("run_attempt", 1)) != latest_run_attempt
                or fresh_latest.get("status") != "completed"
                or fresh_latest.get("conclusion") != "success"
            ):
                waiting_reasons.append("verifier_rerun_changed_during_evaluation")

    # 6a. For Cargo PRs gated by verify-vet, strictly validate the manifest-SHA-bound imports.lock artifact.
    if (
        eco_name == "cargo"
        and "verify-vet" in set(eco_cfg["required_jobs"])
        and checked_merge_sha is not None
        and latest_run_id is not None
        and latest_run_attempt is not None
        and not (blocked_reasons or unknown_reasons or review_reasons or waiting_reasons or stale_reasons)
    ):
        if len(vet_manifest_shas) > 1:
            blocked_reasons.append("vet_imports_manifest_ambiguous")
        elif not vet_manifest_shas:
            # Pre-rollout verifier run before manifest-bound artifacts were emitted -> bounded recovery via rebase.
            stale_reasons.append("vet_imports_artifact_expired_or_legacy")
        else:
            expected_manifest_sha = next(iter(vet_manifest_shas))
            expected_art_name = f"vet-imports-{checked_merge_sha}-a{latest_run_attempt}-{expected_manifest_sha}"
            configured_vet_stores = [str(p) for p in (eco_cfg.get("vet_store_paths") or ["supply-chain"])]
            try:
                artifacts = client.paginate_envelope(
                    f"repos/{repo}/actions/runs/{latest_run_id}/artifacts",
                    "artifacts",
                )
            except RateLimitError:
                raise
            except Exception as exc:
                unknown_reasons.append(f"vet_imports_artifact_lookup_failed:{type(exc).__name__}")
                artifacts = []
            if not unknown_reasons:
                named_arts = [
                    a for a in artifacts
                    if isinstance(a, dict)
                    and a.get("name") == expected_art_name
                    and isinstance(a.get("id"), int)
                ]
                active_arts = [a for a in named_arts if a.get("expired") is not True]
                if not active_arts:
                    run_completed_dt = _parse_iso_utc(latest_run_started_at)
                    now_art = now_utc or dt.datetime.now(dt.timezone.utc)
                    is_expired = any(a.get("expired") is True for a in named_arts) or (
                        run_completed_dt is not None
                        and (now_art - run_completed_dt) >= dt.timedelta(days=VET_ARTIFACT_LEGACY_AGE_DAYS)
                    )
                    if is_expired:
                        stale_reasons.append("vet_imports_artifact_expired_or_legacy")
                    else:
                        blocked_reasons.append("vet_imports_artifact_missing")
                elif len(active_arts) != 1:
                    blocked_reasons.append("vet_imports_artifact_ambiguous")
                else:
                    try:
                        zip_bytes = client.download_artifact_zip(repo, int(active_arts[0]["id"]))
                        vet_imports_files = verify_vet_imports_artifact(
                            zip_bytes,
                            checked_merge_sha,
                            configured_vet_stores,
                            expected_manifest_sha,
                        )
                    except RateLimitError:
                        raise
                    except VetArtifactValidationError as exc:
                        blocked_reasons.append(f"vet_imports_artifact_invalid:{exc}")
                    except Exception as exc:
                        unknown_reasons.append(f"vet_imports_artifact_download_failed:{type(exc).__name__}")

    # 6b. Silence verified Dependabot Cargo cooldown drift (BN-CC12) without bypassing cooldown or merging.
    # If the ONLY review holds are compatible forward `cargo_lock_version_mismatch` entries whose resolved
    # crate version was inside the cooldown window when Dependabot opened the commit, wait quietly within
    # a bounded grace period for Dependabot's next run to supersede the PR with matching metadata.
    if (
        eco_name == "cargo"
        and parsed_deps
        and not blocked_reasons
        and not unknown_reasons
        and not waiting_reasons
        and review_reasons
        and cooldown_candidates
    ):
        expected_mismatch_reasons = {
            f"{c.file_path}:cargo_lock_version_mismatch:{c.crate}:declared={c.declared_version}:actual={c.actual_version}"
            for c in cooldown_candidates
        }
        cand_pairs_by_file: dict[str, set[tuple[str, str]]] = {}
        for c in cooldown_candidates:
            cand_pairs_by_file.setdefault(c.file_path, set()).add((c.crate, c.actual_version))
        allowed_edge_reasons = {
            em.reason
            for em in cooldown_edge_mismatches
            if set(em.substitutions).issubset(cand_pairs_by_file.get(em.file_path, set()))
        }
        drifted_crates = {c.crate for c in cooldown_candidates}
        # Refuse silencing if one lockfile matched the declared version while another drifted.
        mixed_lockfiles = bool(matched_declared_deps & drifted_crates)
        accounted_declared = matched_declared_deps | drifted_crates
        if (
            not mixed_lockfiles
            and set(review_reasons) == (expected_mismatch_reasons | allowed_edge_reasons)
            and accounted_declared == {d.name for d in parsed_deps}
        ):
            now = now_utc or dt.datetime.now(dt.timezone.utc)
            pr_head_time = (
                _parse_iso_utc(dependabot_commit_date)
                or _parse_iso_utc(commit_date)
                or _parse_iso_utc(pr.get("created_at"))
            )
            cooldown_days = int(policy.get("cooldown_days", 7))
            grace_days = int(policy.get("cooldown_supersede_grace_days", 12))
            if pr_head_time is not None and (now - pr_head_time) < dt.timedelta(days=grace_days):
                verified_waits: list[str] = []
                all_cooldown_drift = True
                for cand in cooldown_candidates:
                    try:
                        published_at = client.get_crate_version_published_at(cand.crate, cand.actual_version)
                    except CratesIoLookupError:
                        unknown_reasons.append(f"crates_io_lookup_failed:{cand.crate}@{cand.actual_version}")
                        all_cooldown_drift = False
                        break
                    if (
                        published_at is None
                        or published_at > pr_head_time + dt.timedelta(minutes=5)
                        or (pr_head_time - published_at) >= dt.timedelta(days=cooldown_days)
                        or (now - published_at) >= dt.timedelta(days=cooldown_days + 7)
                    ):
                        all_cooldown_drift = False
                        break
                    verified_waits.append(
                        f"waiting_for_cooldown_supersede:{cand.file_path}:{cand.crate}:{cand.declared_version}->{cand.actual_version}"
                    )
                if all_cooldown_drift and verified_waits:
                    waiting_reasons.extend(sorted(set(verified_waits)))

    # 7. Persistent age escalation for stuck Unknown/Waiting PRs (including Waiting with review reasons).
    # Unvetted PRs waiting for upstream cargo-vet audits remain quiet until overdue, cooldown-drift waits
    # carry their own grace window above, and a rerun newly detected during freshness confirmation waits
    # for the next sweep to age from its run start.
    non_vet_waiting = [
        r
        for r in waiting_reasons
        if r != "waiting_for_vet" and not r.startswith("waiting_for_cooldown_supersede:")
    ]
    active_ci_waiting = [r for r in non_vet_waiting if r.startswith("verifier_run_pending:")]
    not_started_waiting = [r for r in non_vet_waiting if r == "verifier_run_not_started"]
    setup_failure_waiting = [r for r in non_vet_waiting if r.startswith("verifier_setup_failure:")]
    if not blocked_reasons and (
        unknown_reasons or active_ci_waiting or not_started_waiting or setup_failure_waiting
    ):
        persistent_hours = int(policy.get("persistent_unknown_hours", 24))
        now = now_utc or dt.datetime.now(dt.timezone.utc)
        candidate_ages: list[float] = []
        if unknown_reasons:
            pr_ref_time = _parse_iso_utc(pr.get("updated_at")) or _parse_iso_utc(commit_date)
            if pr_ref_time is not None:
                candidate_ages.append((now - pr_ref_time).total_seconds() / 3600.0)
        if not_started_waiting:
            head_ref_time = _parse_iso_utc(commit_date) or _parse_iso_utc(pr.get("updated_at"))
            if head_ref_time is not None:
                candidate_ages.append((now - head_ref_time).total_seconds() / 3600.0)
        if active_ci_waiting:
            ci_ref_time = (
                _parse_iso_utc(latest_run_started_at)
                or _parse_iso_utc(pr.get("updated_at"))
                or _parse_iso_utc(commit_date)
            )
            if ci_ref_time is not None:
                candidate_ages.append((now - ci_ref_time).total_seconds() / 3600.0)
        if setup_failure_waiting:
            # Anchor setup-failure age to the earliest failed run creation time on this head
            # so reruns / extra attempts cannot reset the 24-hour escalation clock.
            setup_ref_time = (
                _parse_iso_utc(earliest_failed_run_created_at)
                or _parse_iso_utc(latest_run_started_at)
                or _parse_iso_utc(commit_date)
                or _parse_iso_utc(pr.get("updated_at"))
            )
            if setup_ref_time is not None:
                candidate_ages.append((now - setup_ref_time).total_seconds() / 3600.0)
        if candidate_ages:
            max_age = max(candidate_ages)
            if max_age >= persistent_hours:
                blocked_reasons.append(f"persistent_pending_state:{int(max_age)}h")

    # 7b. If a waiting_for_vet PR ran against an older supply-chain/ tree on main, request a rebase
    # so Dependabot re-runs verify-vet against the refreshed imports.lock / audits.toml.
    # Always inspect EVERY configured vet store because verify-vet evaluates all stores in the repo.
    vet_refresh_needed = False
    has_human_hold = any(r.startswith("human_hold_label:") for r in review_reasons)
    if (
        not blocked_reasons
        and not unknown_reasons
        and not has_human_hold
        and waiting_reasons == ["waiting_for_vet"]
        and checked_base_sha is not None
        and checked_base_sha != live_main_sha
    ):
        configured_vet_stores = [str(p) for p in (eco_cfg.get("vet_store_paths") or ["supply-chain"])]
        for store_path in configured_vet_stores:
            try:
                old_vet_sha = client.get_tree_entry_sha(
                    repo, checked_base_sha, store_path, expected_type="tree"
                )
                new_vet_sha = client.get_tree_entry_sha(
                    repo, live_main_sha, store_path, expected_type="tree"
                )
            except RateLimitError:
                raise
            except Exception as exc:
                stale_reasons.append(f"vet_store_lookup_failed:{type(exc).__name__}")
                old_vet_sha, new_vet_sha = None, None
            if new_vet_sha is not None and old_vet_sha != new_vet_sha:
                vet_refresh_needed = True
                if store_path == "supply-chain":
                    stale_reasons.append(
                        f"vet_store_updated_on_main:{(old_vet_sha or 'none')[:12]}!={new_vet_sha[:12]}"
                    )
                else:
                    stale_reasons.append(
                        f"vet_store_updated_on_main:{store_path}:{(old_vet_sha or 'none')[:12]}!={new_vet_sha[:12]}"
                    )

    # 7b-2. If a waiting_for_vet run has aged past GitHub Actions' rerun eligibility window (>=28d
    # from the run's original created_at, which stays fixed across reruns), trigger a bounded
    # `@dependabot rebase` so the PR receives a fresh verifier run instead of stranding.
    aged_ref_ts = latest_run_created_at or latest_run_started_at
    if (
        not blocked_reasons
        and not unknown_reasons
        and not has_human_hold
        and not vet_refresh_needed
        and waiting_reasons == ["waiting_for_vet"]
        and aged_ref_ts is not None
    ):
        run_created_dt = _parse_iso_utc(aged_ref_ts)
        now_aged = now_utc or dt.datetime.now(dt.timezone.utc)
        if run_created_dt is not None and (now_aged - run_created_dt) >= dt.timedelta(days=VET_RERUN_AGED_DAYS):
            vet_refresh_needed = True
            stale_reasons.append("vet_run_aged_for_rerun_refresh")

    # 7c. If a completed pre-verification setup failure (or an older unstarted PR) is also behind main,
    # rebase onto current main so a fresh verification run triggers automatically without alerting.
    stale_recovery_needed = False
    if (
        not blocked_reasons
        and not unknown_reasons
        and not has_human_hold
        and not vet_refresh_needed
        and stale_reasons
        and waiting_reasons
    ):
        if all(r.startswith("verifier_setup_failure:") for r in waiting_reasons):
            stale_recovery_needed = True
        elif waiting_reasons == ["verifier_run_not_started"]:
            now = now_utc or dt.datetime.now(dt.timezone.utc)
            # Require both commit timestamp and PR update timestamp to be present and past the grace
            # window so a freshly pushed old commit (or missing metadata) never races webhook dispatch.
            commit_dt = _parse_iso_utc(commit_date)
            updated_dt = _parse_iso_utc(pr.get("updated_at"))
            if (
                commit_dt is not None
                and updated_dt is not None
                and (now - max(commit_dt, updated_dt)) >= dt.timedelta(minutes=STALE_NOT_STARTED_GRACE_MINUTES)
            ):
                stale_recovery_needed = True

    # 8. Combine ALL observations: definite Blocked outranks Unknown (`mergeable: null`),
    # and pending verification or upstream cargo-vet waits settle before sending a Review alert.
    all_reasons = tuple(blocked_reasons + unknown_reasons + review_reasons + waiting_reasons + stale_reasons)
    if blocked_reasons:
        decision = Decision.BLOCKED
        next_action = "Alert maintainer with failing run / conflict details"
    elif unknown_reasons:
        decision = Decision.UNKNOWN
        next_action = "Retry bounded snapshot read; alert if persistent"
    elif vet_refresh_needed:
        decision = Decision.STALE
        next_action = "Request Dependabot rebase to re-check updated cargo-vet store"
    elif stale_recovery_needed:
        decision = Decision.STALE
        next_action = "Request Dependabot rebase to retry verification on current main"
    elif waiting_reasons:
        decision = Decision.WAITING
        if waiting_reasons == ["waiting_for_vet"]:
            next_action = "Wait silently for upstream cargo-vet audits"
        elif all(r.startswith("waiting_for_cooldown_supersede:") for r in waiting_reasons):
            next_action = "Wait silently for Dependabot to supersede after cooldown"
        elif all(r.startswith("verifier_setup_failure:") for r in waiting_reasons):
            next_action = "Wait silently on transient pre-verification CI setup failure"
        else:
            next_action = "Wait for verification run to complete"
    elif review_reasons:
        decision = Decision.REVIEW
        next_action = "Hold for maintainer review with reason list"
    elif stale_reasons:
        decision = Decision.STALE
        next_action = "Request Dependabot rebase onto current main"
    else:
        decision = Decision.ELIGIBLE
        next_action = "Squash merge with clean trailer-free message"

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
        checked_base_sha=checked_base_sha,
        checked_merge_sha=checked_merge_sha,
        head_ref=head_ref,
        verifier_workflow_id=wf_id,
        verifier_run_id=latest_run_id,
        verifier_run_attempt=latest_run_attempt,
        commit_date=commit_date,
        deps=tuple(parsed_deps),
        existing_labels=raw_labels,
        vet_imports_files=vet_imports_files,
        branch_update_commits=branch_update_commits,
    )


def _ensure_label(client: GitHubClient, repo: str, label: str, ensured: set[tuple[str, str]]) -> None:
    if (repo, label) in ensured:
        return
    color, desc = LABEL_SPECS[label]
    try:
        client.request_json(
            "POST",
            f"repos/{repo}/labels",
            {"name": label, "color": color, "description": desc},
        )
    except GitHubApiError as exc:
        if not (exc.status == 422 and exc.has_error_code("already_exists")):
            raise
    ensured.add((repo, label))


def _sync_bot_labels(
    client: GitHubClient,
    repo: str,
    pr_number: int,
    existing: tuple[str, ...],
    desired: set[str],
    ensured: set[tuple[str, str]],
) -> None:
    existing_set = set(existing)
    to_add = sorted(desired - existing_set)
    to_remove = sorted((existing_set & MANAGED_BOT_LABELS) - desired)
    for lbl in to_add:
        _ensure_label(client, repo, lbl, ensured)
    if to_add:
        client.request_json("POST", f"repos/{repo}/issues/{pr_number}/labels", {"labels": to_add})
    for lbl in to_remove:
        try:
            client.request_json(
                "DELETE", f"repos/{repo}/issues/{pr_number}/labels/{quote(lbl, safe='')}"
            )
        except GitHubApiError as exc:
            if exc.status != 404:
                raise


def _app_comments(
    client: GitHubClient, repo: str, pr_number: int, app_bot_login: str
) -> list[dict[str, Any]]:
    comments = client.paginate(f"repos/{repo}/issues/{pr_number}/comments")
    return [c for c in comments if (c.get("user") or {}).get("login") == app_bot_login]


def _is_stale_diagnostic(reason: str) -> bool:
    return reason in STALE_DIAGNOSTIC_EXACT or reason.startswith(STALE_DIAGNOSTIC_PREFIXES)


def _alert_reasons(reasons: tuple[str, ...]) -> tuple[str, ...]:
    """Strip volatile base-staleness diagnostics and stabilize elapsed-time/pending tokens for PR alert comments."""
    rendered: list[str] = []
    seen: set[str] = set()
    for r in reasons:
        if _is_stale_diagnostic(r):
            continue
        if r.startswith("persistent_pending_state:"):
            item = "persistent_pending_state"
        elif r.startswith("verifier_run_pending:"):
            item = "verifier_run_pending"
        else:
            item = r
        if item not in seen:
            seen.add(item)
            rendered.append(item)
    return tuple(rendered) if rendered else reasons


def _classify_setup_failure(
    jobs: list[dict[str, Any]],
    required_jobs: set[str],
    step_re: re.Pattern[str],
) -> str | None:
    """Return `verifier_setup_failure:<step>` only if every failed job is a required job that died strictly in an allowlisted pre-verification setup step before a strictly skipped SHA marker."""
    if not jobs:
        return None
    bad_jobs: list[dict[str, Any]] = []
    for j in jobs:
        jc = str(j.get("conclusion") or "")
        if jc not in KNOWN_ACTIONS_CONCLUSIONS:
            return None
        if jc in ("failure", "timed_out", "cancelled"):
            bad_jobs.append(j)
    if not bad_jobs:
        return None
    matched_steps: list[str] = []
    for job in bad_jobs:
        if str(job.get("name", "")) not in required_jobs:
            return None
        steps = job.get("steps") or []
        if not steps:
            return None
        marker_numbers: list[int] = []
        for s in steps:
            sc = str(s.get("conclusion") or "")
            if sc not in KNOWN_ACTIONS_CONCLUSIONS:
                return None
            if step_re.fullmatch(str(s.get("name", ""))):
                if sc != "skipped":
                    return None
                snum = s.get("number")
                if not isinstance(snum, int) or isinstance(snum, bool):
                    return None
                marker_numbers.append(snum)
        if len(marker_numbers) != 1:
            return None
        marker_num = marker_numbers[0]
        failing_steps = [
            s
            for s in steps
            if str(s.get("conclusion") or "") in ("failure", "timed_out", "cancelled")
        ]
        if not failing_steps:
            return None
        for s in failing_steps:
            sname = str(s.get("name", ""))
            snum = s.get("number")
            if not isinstance(snum, int) or isinstance(snum, bool) or snum >= marker_num:
                return None
            if sname not in SETUP_FAILURE_STEP_NAMES:
                return None
            if sname not in matched_steps:
                matched_steps.append(sname)
    if not matched_steps:
        return None
    return f"verifier_setup_failure:{matched_steps[0]}"


def _canonical_alert_reason(reason: str) -> str:
    """Normalize volatile per-sweep diagnostics (like moving base SHAs or elapsed hours) for alert deduplication."""
    for prefix in (
        "pr_base_behind_main:",
        "pr_commit_parent_behind_main:",
        "stale_base:",
        "vet_store_updated_on_main:",
        "persistent_pending_state:",
        "rebase_stalled:",
        "verifier_run_pending:",
        "verifier_setup_failure:",
    ):
        if reason.startswith(prefix):
            return prefix[:-1]
    return reason


def _deps_key(deps: tuple[DependencyChange, ...]) -> str:
    dep_key = sorted((d.name, d.version, d.update_type) for d in deps)
    return hashlib.sha256(
        json.dumps(dep_key, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]


def _extract_comment_reason_lines(body: str) -> set[str]:
    return {
        m.group(1)
        for m in re.finditer(r"^- `([^`\n]+)`\s*$", body, re.MULTILINE)
    }


def _alert_key(
    decision: Decision,
    reasons: tuple[str, ...],
    deps: tuple[DependencyChange, ...] = (),
) -> str:
    alert_reasons = _alert_reasons(reasons)
    canonical = sorted(
        {
            _canonical_alert_reason(r)
            for r in alert_reasons
            if r not in VOLATILE_ALERT_ONLY_EXACT and not r.startswith("verifier_run_pending:")
        }
    )
    dep_key = sorted((d.name, d.version, d.update_type) for d in deps)
    payload = json.dumps(
        {"decision": decision.value, "deps": dep_key, "reasons": canonical},
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def _status_marker(
    head_sha: str,
    decision: Decision,
    reasons: tuple[str, ...],
    deps: tuple[DependencyChange, ...] = (),
) -> str:
    digest = _alert_key(decision, reasons, deps)
    deps_digest = _deps_key(deps)
    return f"{STATUS_MARKER_PREFIX}head={head_sha}:decision={decision.value}:key={digest}:deps={deps_digest} -->"


def _latest_status_comment(
    bot_comments: list[dict[str, Any]],
) -> tuple[dict[str, Any], str, str, str | None, str | None] | None:
    """Return `(comment, head_sha, decision, key_digest, deps_digest)` for the latest bot status comment."""
    for c in reversed(bot_comments):
        body = str(c.get("body", ""))
        m = STATUS_MARKER_RE.search(body)
        if not m:
            continue
        key_digest = m.group("digest") if m.group("kind") == "key" else None
        deps_digest = m.group("deps")
        return c, m.group("head"), m.group("decision"), key_digest, deps_digest
    return None


def _parse_rebase_tracking(
    bot_comments: list[dict[str, Any]],
) -> tuple[int | None, list[dict[str, str]]]:
    """Return `(comment_id, requests)` from the App's rebase-tracking comment if present."""
    for c in reversed(bot_comments):
        body = str(c.get("body", ""))
        m = REBASE_STATE_RE.search(body)
        if not m:
            continue
        try:
            data = json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and isinstance(data.get("requests"), list):
            reqs: list[dict[str, str]] = []
            for r in data["requests"]:
                if isinstance(r, dict) and isinstance(r.get("head"), str) and isinstance(r.get("at"), str):
                    entry: dict[str, str] = {"head": str(r["head"]), "at": str(r["at"])}
                    if isinstance(r.get("mode"), str) and r["mode"]:
                        entry["mode"] = str(r["mode"])
                    reqs.append(entry)
            return int(c["id"]), reqs
    return None, []


def _upsert_rebase_tracking(
    client: GitHubClient,
    repo: str,
    pr_number: int,
    comment_id: int | None,
    requests: list[dict[str, str]],
) -> int | None:
    payload_json = json.dumps({"requests": requests}, separators=(",", ":"), sort_keys=True)
    body = (
        f"Dependabot rebase tracking: {len(requests)} request(s) issued.\n\n"
        f"{REBASE_STATE_PREFIX}{payload_json} -->"
    )
    if comment_id is not None:
        client.request_json("PATCH", f"repos/{repo}/issues/comments/{comment_id}", {"body": body})
        return comment_id
    created = client.request_json("POST", f"repos/{repo}/issues/{pr_number}/comments", {"body": body})
    if isinstance(created, dict) and isinstance(created.get("id"), int):
        return int(created["id"])
    return None


def apply_decision(
    client: GitHubClient,
    policy: dict[str, Any],
    result: EvaluationResult,
    merges_in_repo: int,
    ensured_labels: set[tuple[str, str]],
    *,
    now_utc: dt.datetime | None = None,
) -> ApplyOutcome:
    """Execute the single authorized write action for `result`, returning an explicit `ApplyOutcome`."""
    if result.pr_number is None or result.decision in (Decision.INELIGIBLE, Decision.UNKNOWN):
        return ApplyOutcome(result=result)

    repo = result.repo
    repo_cfg = policy["repositories"][repo]
    pr_number = result.pr_number
    maintainer = str(policy["maintainer"])
    app_bot_login = str(policy["app_bot_login"])
    allow_triage = bool(repo_cfg["allow_triage"])
    allow_automerge = bool(repo_cfg["allow_automerge"])
    max_merges = int(policy["max_merges_per_repo_per_sweep"])
    max_rebases = int(policy["max_rebases_per_pr"])
    rebase_timeout_hours = int(policy.get("rebase_timeout_hours", 12))

    # Sync managed labels once CI settles into a quiet vet or cooldown-drift wait,
    # reconfirming head and verifier run state to avoid flapping labels during concurrent reruns or rebases.
    if result.decision == Decision.WAITING:
        ci_in_flight = any(
            r.startswith("verifier_run_pending:")
            or r.startswith("verifier_setup_failure:")
            or r
            in (
                "verifier_run_not_started",
                "verifier_rerun_changed_during_evaluation",
                "pre_merge_verifier_run_changed",
            )
            for r in result.reasons
        )
        is_vet_wait = "waiting_for_vet" in result.reasons
        is_cooldown_wait = any(r.startswith("waiting_for_cooldown_supersede:") for r in result.reasons)
        desired_wait_labels = {"waiting-for-vet"} if is_vet_wait else set()
        if (
            allow_triage
            and (is_vet_wait or is_cooldown_wait)
            and not ci_in_flight
            and (set(result.existing_labels) & MANAGED_BOT_LABELS) != desired_wait_labels
        ):
            still_settled = True
            if result.verifier_workflow_id is not None and result.verifier_run_id is not None:
                fresh_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
                fresh_head_sha = str((fresh_pr.get("head") or {}).get("sha", ""))
                fresh_labels = tuple(
                    sorted(str(lbl.get("name", "")) for lbl in fresh_pr.get("labels") or [])
                )
                pre_runs = client.paginate_envelope(
                    f"repos/{repo}/actions/workflows/{result.verifier_workflow_id}/runs?event=pull_request&head_sha={result.head_sha}",
                    "workflow_runs",
                )
                pre_latest = _select_latest_verifier_run(
                    pre_runs,
                    repo,
                    result.head_ref or str((fresh_pr.get("head") or {}).get("ref", "")),
                    result.head_sha,
                    pr_number,
                )
                has_fresh_hold = bool(set(fresh_labels) & HUMAN_HOLD_LABELS)
                if (
                    fresh_pr.get("state") != "open"
                    or fresh_pr.get("draft")
                    or has_fresh_hold
                    or fresh_head_sha != result.head_sha
                    or pre_latest is None
                    or int(pre_latest["id"]) != result.verifier_run_id
                    or int(pre_latest.get("run_attempt", 1)) != result.verifier_run_attempt
                    or pre_latest.get("status") != "completed"
                    or pre_latest.get("conclusion") != "success"
                ):
                    still_settled = False
                else:
                    result = dataclasses.replace(result, existing_labels=fresh_labels)
            existing_managed = set(result.existing_labels) & MANAGED_BOT_LABELS
            if still_settled and existing_managed != desired_wait_labels:
                had_stale = bool(existing_managed - desired_wait_labels)
                _sync_bot_labels(
                    client, repo, pr_number, result.existing_labels, desired_wait_labels, ensured_labels
                )
                action = (
                    "cleared stale bot labels"
                    if had_stale and (not desired_wait_labels or desired_wait_labels.issubset(existing_managed))
                    else "synced waiting-for-vet label"
                )
                return ApplyOutcome(result=dataclasses.replace(result, applied_action=action))
        return ApplyOutcome(result=result)

    if result.decision == Decision.ELIGIBLE:
        if not allow_automerge:
            return ApplyOutcome(result=dataclasses.replace(result, applied_action="skipped (allow_automerge=false)"))
        if merges_in_repo >= max_merges:
            if allow_triage and (set(result.existing_labels) & MANAGED_BOT_LABELS):
                _sync_bot_labels(client, repo, pr_number, result.existing_labels, set(), ensured_labels)
            return ApplyOutcome(result=dataclasses.replace(result, applied_action="deferred (merge budget reached)"))
        if not result.ecosystem or not result.deps:
            return ApplyOutcome(result=dataclasses.replace(result, applied_action="aborted (missing parsed deps)"))

        # Final pre-merge re-verification right before PUT /merge (PR, main ref, AND verifier run/attempt).
        default_branch = str(repo_cfg["default_branch"])
        fresh_ref = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
        fresh_main_sha = str((fresh_ref.get("object") or {}).get("sha", ""))
        fresh_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
        fresh_ineligible, fresh_holds, _, _, fresh_labels = _check_pr_invariants(
            policy, repo, fresh_pr, fresh_main_sha
        )
        fresh_head_sha = str((fresh_pr.get("head") or {}).get("sha", ""))
        fresh_base_sha = str((fresh_pr.get("base") or {}).get("sha", ""))
        fresh_merge_sha = str(fresh_pr.get("merge_commit_sha") or "")
        run_still_current = True
        if result.verifier_workflow_id is not None and result.verifier_run_id is not None:
            pre_runs = client.paginate_envelope(
                f"repos/{repo}/actions/workflows/{result.verifier_workflow_id}/runs?event=pull_request&head_sha={result.head_sha}",
                "workflow_runs",
            )
            pre_latest = _select_latest_verifier_run(
                pre_runs, repo, result.head_ref or str((fresh_pr.get("head") or {}).get("ref", "")),
                result.head_sha, pr_number,
            )
            if (
                pre_latest is None
                or int(pre_latest["id"]) != result.verifier_run_id
                or int(pre_latest.get("run_attempt", 1)) != result.verifier_run_attempt
                or pre_latest.get("status") != "completed"
                or pre_latest.get("conclusion") != "success"
            ):
                run_still_current = False
        if (
            fresh_ineligible
            or fresh_holds
            or fresh_head_sha != result.head_sha
            or (result.checked_base_sha and fresh_main_sha != result.checked_base_sha)
            or fresh_base_sha != fresh_main_sha
            or fresh_pr.get("mergeable") is not True
            or (result.checked_merge_sha and fresh_merge_sha != result.checked_merge_sha)
            or not run_still_current
        ):
            return ApplyOutcome(
                result=dataclasses.replace(
                    result,
                    decision=(
                        Decision.REVIEW
                        if fresh_holds
                        else (Decision.WAITING if not run_still_current else Decision.UNKNOWN)
                    ),
                    reasons=result.reasons + (
                        "pre_merge_verifier_run_changed"
                        if not run_still_current
                        else "pre_merge_freshness_check_failed",
                    ),
                    applied_action="aborted before merge (state changed)",
                )
            )

        title, body = build_clean_squash_message(pr_number, result.ecosystem, list(result.deps))
        head_ref_name = result.head_ref or str((fresh_pr.get("head") or {}).get("ref", ""))
        changed_vet_files: list[tuple[str, bytes]] = []
        for rel_path, raw_bytes in result.vet_imports_files:
            try:
                _, _, main_text = client.get_tree_blob_text(repo, fresh_main_sha, rel_path)
            except RateLimitError:
                raise
            except Exception as exc:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.UNKNOWN,
                        reasons=result.reasons + (f"vet_imports_main_compare_failed:{type(exc).__name__}",),
                        applied_action="aborted before merge (vet store read failed)",
                    ),
                    halt_repo=True,
                    error=f"{repo}#{pr_number}: failed reading {rel_path} at {fresh_main_sha[:12]}: {exc}",
                )
            if main_text.encode("utf-8") != raw_bytes:
                changed_vet_files.append((rel_path, raw_bytes))

        merge_target_sha = result.head_sha
        pushed_vet_commit = False
        if changed_vet_files:
            if not head_ref_name:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.UNKNOWN,
                        reasons=result.reasons + ("missing_head_ref_for_vet_commit",),
                        applied_action="aborted before merge (missing head ref)",
                    ),
                    halt_repo=True,
                    error=f"{repo}#{pr_number}: missing head_ref for imports.lock commit",
                )
            try:
                new_head_sha = client.create_commit_on_branch(
                    repo,
                    head_ref_name,
                    result.head_sha,
                    CONTROLLER_VET_COMMIT_HEADLINE,
                    changed_vet_files,
                )
                merge_target_sha = new_head_sha
                pushed_vet_commit = True
            except Exception as exc:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.UNKNOWN,
                        reasons=result.reasons + (f"vet_imports_commit_error:{type(exc).__name__}",),
                        applied_action="aborted before merge (imports.lock commit failed)",
                    ),
                    halt_repo=True,
                    error=f"{repo}#{pr_number}: failed creating CAS imports.lock commit: {exc}",
                )

        # Unconditionally revalidate PR invariants + head SHA first, then live main SHA immediately
        # before EVERY merge attempt (including after retry sleep and on no-commit paths).
        # Never force-reset the branch on failure: next sweep cleanly recovers the `[dependabot skip]` commit.
        merge_resp: Any = None
        merge_exc: Exception | None = None
        max_merge_attempts = 5 if pushed_vet_commit else 1
        for merge_attempt in range(1, max_merge_attempts + 1):
            try:
                pr_now = client.get_json(f"repos/{repo}/pulls/{pr_number}")
                now_ineligible, now_holds, _, _, fresh_labels = _check_pr_invariants(
                    policy, repo, pr_now, fresh_main_sha
                )
                now_head_sha = str((pr_now.get("head") or {}).get("sha", ""))
                if (
                    pushed_vet_commit
                    and not now_ineligible
                    and not now_holds
                    and now_head_sha == result.head_sha
                    and merge_attempt < max_merge_attempts
                ):
                    # GitHub REST `pulls/{n}.head.sha` can briefly lag behind GraphQL
                    # `createCommitOnBranch`; wait for the exact pre-commit head to sync
                    # without tolerating holds, ineligibility, or any third SHA.
                    time.sleep(2.0)
                    continue
                if now_ineligible or now_holds or now_head_sha != merge_target_sha:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=(
                                Decision.INELIGIBLE
                                if now_ineligible
                                else (Decision.REVIEW if now_holds else Decision.UNKNOWN)
                            ),
                            reasons=result.reasons + ("pr_state_changed_before_merge",),
                            applied_action="aborted before merge (PR state changed)",
                        ),
                        merge_consumed=pushed_vet_commit,
                        halt_repo=pushed_vet_commit,
                    )
                ref_now = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
                live_main_now = str((ref_now.get("object") or {}).get("sha", ""))
                if live_main_now != fresh_main_sha:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.UNKNOWN,
                            reasons=result.reasons + ("main_advanced_before_merge",),
                            applied_action="aborted before merge (main advanced)",
                        ),
                        merge_consumed=pushed_vet_commit,
                        halt_repo=True,
                        error=f"{repo}#{pr_number}: main advanced from {fresh_main_sha[:12]} to {live_main_now[:12]} before merge",
                    )
            except Exception as exc:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.UNKNOWN,
                        reasons=result.reasons + (f"pre_merge_recheck_error:{type(exc).__name__}",),
                        applied_action="aborted before merge (recheck failed)",
                    ),
                    merge_consumed=pushed_vet_commit,
                    halt_repo=True,
                    error=f"{repo}#{pr_number}: pre-merge recheck failed: {exc}",
                )
            try:
                merge_resp = client.request_json(
                    "PUT",
                    f"repos/{repo}/pulls/{pr_number}/merge",
                    {
                        "sha": merge_target_sha,
                        "merge_method": "squash",
                        "commit_title": title,
                        "commit_message": body,
                    },
                )
                merge_exc = None
                break
            except GitHubApiError as exc:
                merge_exc = exc
                if pushed_vet_commit and exc.status in (405, 409) and merge_attempt < max_merge_attempts:
                    time.sleep(2.0)
                    continue
                break
            except Exception as exc:
                merge_exc = exc
                break

        # Resolve ambiguous merge errors (e.g. client timeout after server accepted merge) by re-reading PR state
        # and verifying the merged head SHA, target repo, and base branch all match our exact merge target.
        if merge_exc is not None:
            try:
                post_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
            except Exception:
                post_pr = None
            if (
                isinstance(post_pr, dict)
                and post_pr.get("merged") is True
                and isinstance(post_pr.get("merge_commit_sha"), str)
                and post_pr["merge_commit_sha"]
                and str((post_pr.get("head") or {}).get("sha", "")) == merge_target_sha
                and str((post_pr.get("base") or {}).get("ref", "")) == default_branch
                and ((post_pr.get("base") or {}).get("repo") or {}).get("full_name") in (None, repo)
            ):
                merge_resp = {"merged": True, "sha": post_pr["merge_commit_sha"]}
                merge_exc = None

        if merge_exc is not None:
            # Ambiguous merge outcome: consume merge budget and halt further writes in this repo!
            return ApplyOutcome(
                result=dataclasses.replace(
                    result,
                    decision=Decision.UNKNOWN,
                    reasons=result.reasons + (f"merge_request_error:{type(merge_exc).__name__}",),
                    applied_action="merge request failed (repo halted for safety)",
                ),
                merge_consumed=True,
                halt_repo=True,
                error=f"{repo}#{pr_number}: merge request failed: {merge_exc}",
            )

        if not isinstance(merge_resp, dict) or merge_resp.get("merged") is not True:
            return ApplyOutcome(
                result=dataclasses.replace(
                    result,
                    decision=Decision.UNKNOWN,
                    reasons=result.reasons + ("merge_not_confirmed",),
                    applied_action="merge not confirmed (repo halted for safety)",
                ),
                merge_consumed=True,
                halt_repo=True,
                error=f"{repo}#{pr_number}: merge response did not confirm merged=true: {merge_resp}",
            )

        landed_sha = str(merge_resp.get("sha", ""))
        sha_re = sha_regex_for_format(repo_cfg["object_format"])
        if not sha_re.fullmatch(landed_sha):
            return ApplyOutcome(
                result=dataclasses.replace(result, applied_action="merged (unexpected landed SHA)"),
                merge_consumed=True,
                halt_repo=True,
                error=f"{repo}#{pr_number}: unexpected landed SHA {landed_sha!r}",
            )

        # Post-merge landed-commit ancestry verification (merge already committed!).
        post_merge_error: str | None = None
        halt_repo = False
        try:
            landed = client.get_json(f"repos/{repo}/git/commits/{landed_sha}")
            landed_parents = [str(p.get("sha", "")) for p in landed.get("parents") or []]
            if result.checked_base_sha and landed_parents != [result.checked_base_sha]:
                post_merge_error = (
                    f"CRITICAL: Post-merge parent mismatch on {repo}#{pr_number} "
                    f"(landed {landed_sha[:12]}): expected {result.checked_base_sha}, got {landed_parents}"
                )
                halt_repo = True
        except Exception as exc:
            post_merge_error = f"{repo}#{pr_number}: post-merge commit verification failed: {exc}"
            halt_repo = True

        # Best-effort cleanup of stale bot labels ONLY when no critical incident halted the repo.
        cleanup_note = ""
        if not halt_repo and allow_triage and (set(fresh_labels) & MANAGED_BOT_LABELS):
            try:
                _sync_bot_labels(client, repo, pr_number, fresh_labels, set(), ensured_labels)
            except RateLimitError as exc:
                cleanup_note = " (label cleanup rate-limited)"
                halt_repo = True
                if post_merge_error is None:
                    post_merge_error = f"{repo}#{pr_number}: post-merge label cleanup rate-limited: {exc}"
            except Exception as exc:
                cleanup_note = " (label cleanup warning)"
                if post_merge_error is None:
                    post_merge_error = f"{repo}#{pr_number}: post-merge label cleanup warning: {exc}"

        return ApplyOutcome(
            result=dataclasses.replace(result, applied_action=f"merged ({landed_sha[:12]}){cleanup_note}"),
            merge_consumed=True,
            halt_repo=halt_repo,
            error=post_merge_error,
        )

    if not allow_triage:
        return ApplyOutcome(result=dataclasses.replace(result, applied_action="skipped (allow_triage=false)"))

    if result.decision == Decision.STALE:
        is_vet_refresh = "waiting_for_vet" in result.reasons
        is_stale_recovery = any(
            r.startswith("verifier_setup_failure:") or r == "verifier_run_not_started"
            for r in result.reasons
        )
        desired_stale_labels = {"waiting-for-vet"} if is_vet_refresh else set()
        # Re-read PR invariants before issuing rebase (prevents rebasing a newly held/closed PR).
        default_branch = str(repo_cfg["default_branch"])
        fresh_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
        fresh_ref = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
        fresh_main_sha = str((fresh_ref.get("object") or {}).get("sha", ""))
        fresh_ineligible, fresh_holds, _, _, fresh_labels = _check_pr_invariants(
            policy, repo, fresh_pr, fresh_main_sha
        )
        fresh_head_sha = str((fresh_pr.get("head") or {}).get("sha", ""))
        if fresh_ineligible or fresh_head_sha != result.head_sha:
            return ApplyOutcome(
                result=dataclasses.replace(
                    result,
                    decision=Decision.INELIGIBLE if fresh_ineligible else Decision.UNKNOWN,
                    reasons=result.reasons + tuple(fresh_ineligible or ["pr_head_changed_before_rebase"]),
                    applied_action="aborted rebase (PR state changed)",
                )
            )
        if fresh_holds:
            if is_vet_refresh:
                if (set(fresh_labels) & MANAGED_BOT_LABELS) != desired_stale_labels:
                    _sync_bot_labels(
                        client, repo, pr_number, fresh_labels, desired_stale_labels, ensured_labels
                    )
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        reasons=result.reasons + tuple(fresh_holds),
                        existing_labels=fresh_labels,
                        applied_action="aborted vet-refresh rebase (human hold added)",
                    )
                )
            if is_stale_recovery:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        reasons=result.reasons + tuple(fresh_holds),
                        existing_labels=fresh_labels,
                        applied_action="aborted recovery rebase (human hold added)",
                    )
                )
            held = dataclasses.replace(
                result,
                decision=Decision.REVIEW,
                reasons=result.reasons + tuple(fresh_holds),
                existing_labels=fresh_labels,
            )
            return ApplyOutcome(
                result=_post_alert(client, repo, pr_number, maintainer, app_bot_login, held, ensured_labels)
            )

        if is_vet_refresh and result.verifier_workflow_id is not None and result.verifier_run_id is not None:
            pre_runs = client.paginate_envelope(
                f"repos/{repo}/actions/workflows/{result.verifier_workflow_id}/runs?event=pull_request&head_sha={result.head_sha}",
                "workflow_runs",
            )
            pre_latest = _select_latest_verifier_run(
                pre_runs,
                repo,
                result.head_ref or str((fresh_pr.get("head") or {}).get("ref", "")),
                result.head_sha,
                pr_number,
            )
            if (
                pre_latest is None
                or int(pre_latest["id"]) != result.verifier_run_id
                or int(pre_latest.get("run_attempt", 1)) != result.verifier_run_attempt
                or pre_latest.get("status") != "completed"
                or pre_latest.get("conclusion") != "success"
            ):
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        reasons=result.reasons + ("pre_rebase_verifier_run_changed",),
                        existing_labels=fresh_labels,
                        applied_action="aborted vet-refresh rebase (verifier rerun active)",
                    )
                )

        if is_stale_recovery and result.verifier_workflow_id is not None:
            pre_runs = client.paginate_envelope(
                f"repos/{repo}/actions/workflows/{result.verifier_workflow_id}/runs?event=pull_request&head_sha={result.head_sha}",
                "workflow_runs",
            )
            pre_latest = _select_latest_verifier_run(
                pre_runs,
                repo,
                result.head_ref or str((fresh_pr.get("head") or {}).get("ref", "")),
                result.head_sha,
                pr_number,
            )
            run_changed = (
                (result.verifier_run_id is None and pre_latest is not None)
                or (
                    result.verifier_run_id is not None
                    and (
                        pre_latest is None
                        or int(pre_latest["id"]) != result.verifier_run_id
                        or int(pre_latest.get("run_attempt", 1)) != result.verifier_run_attempt
                        or pre_latest.get("status") != "completed"
                    )
                )
            )
            if run_changed:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        reasons=result.reasons + ("pre_rebase_verifier_run_changed",),
                        existing_labels=fresh_labels,
                        applied_action="aborted recovery rebase (verifier rerun active)",
                    )
                )

        result = dataclasses.replace(result, existing_labels=fresh_labels)

        # Unconditionally escalate interrupted `[dependabot skip]` commits before budget checks:
        # a base-branch merge cannot drop the unwanted intermediate commit, so manual rebase is required.
        if "recovered_interrupted_vet_imports_commit" in result.reasons:
            escalated = dataclasses.replace(
                result,
                decision=Decision.BLOCKED,
                reasons=result.reasons + ("branch_update_requires_manual_rebase",),
            )
            return ApplyOutcome(
                result=_post_alert(
                    client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                )
            )

        # Combine verified commit history with durable `update-branch` tracker entries (ignoring
        # legacy rejected `@dependabot rebase` entries so pre-migration stalled PRs self-heal).
        bot_comments = _app_comments(client, repo, pr_number, app_bot_login)
        track_id, tracked_reqs = _parse_rebase_tracking(bot_comments)
        now = now_utc or dt.datetime.now(dt.timezone.utc)
        ub_reqs = [r for r in tracked_reqs if r.get("mode") == "update-branch"]
        total_updates = max(result.branch_update_commits, len(ub_reqs))

        existing_for_head = [r for r in ub_reqs if r["head"] == result.head_sha]
        if existing_for_head:
            req_time = _parse_iso_utc(existing_for_head[-1]["at"])
            if (
                not is_vet_refresh
                and req_time is not None
                and (now - req_time).total_seconds() / 3600.0 >= rebase_timeout_hours
            ):
                escalated = dataclasses.replace(
                    result,
                    decision=Decision.BLOCKED,
                    reasons=result.reasons + (f"branch_update_stalled:{result.head_sha[:12]}",),
                )
                return ApplyOutcome(
                    result=_post_alert(
                        client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                    )
                )
            if not is_stale_recovery and (set(result.existing_labels) & MANAGED_BOT_LABELS) != desired_stale_labels:
                _sync_bot_labels(
                    client, repo, pr_number, result.existing_labels, desired_stale_labels, ensured_labels
                )
            if is_vet_refresh:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        applied_action="branch update already requested for head",
                    )
                )
            return ApplyOutcome(
                result=dataclasses.replace(result, applied_action="branch update already requested for head")
            )

        if total_updates >= max_rebases:
            if is_vet_refresh:
                if (set(result.existing_labels) & MANAGED_BOT_LABELS) != desired_stale_labels:
                    _sync_bot_labels(
                        client, repo, pr_number, result.existing_labels, desired_stale_labels, ensured_labels
                    )
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        applied_action="vet-refresh branch-update budget reached (waiting silently)",
                    )
                )
            escalated = dataclasses.replace(
                result,
                decision=Decision.BLOCKED,
                reasons=result.reasons + (f"branch_update_limit_exceeded:{total_updates}",),
            )
            return ApplyOutcome(
                result=_post_alert(
                    client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                )
            )

        fresh_base_sha = str((fresh_pr.get("base") or {}).get("sha", ""))
        base_is_behind = (
            fresh_base_sha != fresh_main_sha
            or (result.checked_base_sha is not None and result.checked_base_sha != fresh_main_sha)
            or any(
                r.startswith((
                    "pr_base_behind_main:",
                    "pr_commit_parent_behind_main:",
                    "stale_base:",
                ))
                or r == "pre_onboarding_missing_verify_vet"
                for r in result.reasons
            )
        )
        if not base_is_behind:
            if is_vet_refresh:
                if (set(result.existing_labels) & MANAGED_BOT_LABELS) != desired_stale_labels:
                    _sync_bot_labels(
                        client, repo, pr_number, result.existing_labels, desired_stale_labels, ensured_labels
                    )
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        applied_action="waiting for main to advance before branch update",
                    )
                )
            escalated = dataclasses.replace(
                result,
                decision=Decision.BLOCKED,
                reasons=result.reasons + ("branch_update_already_up_to_date",),
            )
            return ApplyOutcome(
                result=_post_alert(
                    client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                )
            )

        # Final pre-PUT reconfirmation right before updating the branch for recovery updates.
        if is_stale_recovery:
            recheck_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
            recheck_ineligible, recheck_holds, _, _, recheck_labels = _check_pr_invariants(
                policy, repo, recheck_pr, fresh_main_sha
            )
            recheck_head = str((recheck_pr.get("head") or {}).get("sha", ""))
            if recheck_ineligible or recheck_head != result.head_sha:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.INELIGIBLE if recheck_ineligible else Decision.UNKNOWN,
                        reasons=result.reasons + tuple(recheck_ineligible or ["pr_head_changed_before_rebase"]),
                        applied_action="aborted branch update (PR state changed)",
                    )
                )
            if recheck_holds:
                return ApplyOutcome(
                    result=dataclasses.replace(
                        result,
                        decision=Decision.WAITING,
                        reasons=result.reasons + tuple(recheck_holds),
                        existing_labels=recheck_labels,
                        applied_action="aborted recovery branch update (human hold added)",
                    )
                )
            if result.verifier_workflow_id is not None:
                recheck_runs = client.paginate_envelope(
                    f"repos/{repo}/actions/workflows/{result.verifier_workflow_id}/runs?event=pull_request&head_sha={result.head_sha}",
                    "workflow_runs",
                )
                recheck_latest = _select_latest_verifier_run(
                    recheck_runs,
                    repo,
                    result.head_ref or str((recheck_pr.get("head") or {}).get("ref", "")),
                    result.head_sha,
                    pr_number,
                )
                recheck_changed = (
                    (result.verifier_run_id is None and recheck_latest is not None)
                    or (
                        result.verifier_run_id is not None
                        and (
                            recheck_latest is None
                            or int(recheck_latest["id"]) != result.verifier_run_id
                            or int(recheck_latest.get("run_attempt", 1)) != result.verifier_run_attempt
                            or recheck_latest.get("status") != "completed"
                        )
                    )
                )
                if recheck_changed:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.WAITING,
                            reasons=result.reasons + ("pre_rebase_verifier_run_changed",),
                            existing_labels=recheck_labels,
                            applied_action="aborted recovery branch update (verifier rerun active)",
                        )
                    )

        # Persist a durable reservation BEFORE calling `PUT /update-branch` so an accepted update
        # can never escape tracking/stall detection if a subsequent step fails. Roll back the
        # reservation best-effort if the PUT itself is rejected or fails.
        new_reqs = tracked_reqs + [
            {"head": result.head_sha, "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "mode": "update-branch"}
        ]
        reserved_track_id = _upsert_rebase_tracking(client, repo, pr_number, track_id, new_reqs)

        def _rollback_reservation(*, suppress_rate_limit: bool = False) -> None:
            if reserved_track_id is None:
                return
            try:
                _upsert_rebase_tracking(client, repo, pr_number, reserved_track_id, tracked_reqs)
            except RateLimitError:
                if not suppress_rate_limit:
                    raise
            except Exception:
                pass

        # Update PR branch server-side via GitHub CAS API (signed by web-flow, triggers CI).
        # Defer destructive label cleanup until AFTER the PUT is accepted so failure labels
        # are never stripped on a failed or rejected update attempt.
        try:
            client.request_json(
                "PUT",
                f"repos/{repo}/pulls/{pr_number}/update-branch",
                {"expected_head_sha": result.head_sha},
            )
        except RateLimitError:
            _rollback_reservation(suppress_rate_limit=True)
            raise
        except GitHubApiError as exc:
            _rollback_reservation()
            if exc.status == 422:
                try:
                    after_pr = client.get_json(f"repos/{repo}/pulls/{pr_number}")
                except RateLimitError:
                    raise
                except Exception as diag_exc:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.UNKNOWN,
                            reasons=result.reasons + (f"branch_update_diagnostic_failed:{type(diag_exc).__name__}",),
                            applied_action="branch update 422 diagnostic failed (retrying)",
                        )
                    )
                after_head = str((after_pr.get("head") or {}).get("sha", "")) if isinstance(after_pr, dict) else ""
                if not after_head:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.UNKNOWN,
                            reasons=result.reasons + ("branch_update_diagnostic_incomplete",),
                            applied_action="branch update 422 diagnostic incomplete (retrying)",
                        )
                    )
                if after_head != result.head_sha:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.UNKNOWN,
                            reasons=result.reasons + ("pr_head_changed_before_update_branch",),
                            applied_action="aborted branch update (PR head changed concurrently)",
                        )
                    )
                mergeable_now = after_pr.get("mergeable") if isinstance(after_pr, dict) else None
                if mergeable_now is None:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.UNKNOWN,
                            reasons=result.reasons + ("branch_update_mergeable_unknown",),
                            applied_action="branch update 422 with unknown mergeability (retrying)",
                        )
                    )
                if mergeable_now is False:
                    escalated = dataclasses.replace(
                        result,
                        decision=Decision.BLOCKED,
                        reasons=result.reasons + ("merge_conflict",),
                    )
                    return ApplyOutcome(
                        result=_post_alert(
                            client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                        )
                    )
                if is_vet_refresh:
                    return ApplyOutcome(
                        result=dataclasses.replace(
                            result,
                            decision=Decision.WAITING,
                            applied_action="branch update rejected (HTTP 422; waiting silently)",
                        )
                    )
                escalated = dataclasses.replace(
                    result,
                    decision=Decision.BLOCKED,
                    reasons=result.reasons + ("branch_update_rejected:422",),
                )
                return ApplyOutcome(
                    result=_post_alert(
                        client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                    )
                )
            if exc.status in (401, 403, 404):
                escalated = dataclasses.replace(
                    result,
                    decision=Decision.BLOCKED,
                    reasons=result.reasons + (f"branch_update_permission_or_missing:HTTP_{exc.status}",),
                )
                return ApplyOutcome(
                    result=_post_alert(
                        client, repo, pr_number, maintainer, app_bot_login, escalated, ensured_labels
                    )
                )
            return ApplyOutcome(
                result=dataclasses.replace(
                    result,
                    decision=Decision.UNKNOWN,
                    reasons=result.reasons + (f"branch_update_error:HTTP_{exc.status or 'unknown'}",),
                    applied_action="branch update failed transiently",
                )
            )

        if not is_stale_recovery and (set(result.existing_labels) & MANAGED_BOT_LABELS) != desired_stale_labels:
            _sync_bot_labels(
                client, repo, pr_number, result.existing_labels, desired_stale_labels, ensured_labels
            )
        return ApplyOutcome(result=dataclasses.replace(result, applied_action="requested PR branch update"))

    if result.decision in (Decision.BLOCKED, Decision.REVIEW):
        return ApplyOutcome(
            result=_post_alert(client, repo, pr_number, maintainer, app_bot_login, result, ensured_labels)
        )

    return ApplyOutcome(result=result)


def _post_alert(
    client: GitHubClient,
    repo: str,
    pr_number: int,
    maintainer: str,
    app_bot_login: str,
    result: EvaluationResult,
    ensured_labels: set[tuple[str, str]],
) -> EvaluationResult:
    if result.decision == Decision.BLOCKED:
        desired_labels = {"dependency-failed"}
    elif any(r.startswith("needs_local_vet:") for r in result.reasons):
        desired_labels = {"needs-local-vet"}
    elif any(r.startswith("major_update:") for r in result.reasons):
        desired_labels = {"dependency-major"}
    else:
        desired_labels = {"dependency-review"}

    alert_reasons = _alert_reasons(result.reasons)
    alert_key = _alert_key(result.decision, result.reasons, result.deps)
    deps_digest = _deps_key(result.deps)
    marker = _status_marker(result.head_sha, result.decision, result.reasons, result.deps)
    reason_lines = "\n".join(f"- `{r}`" for r in alert_reasons)
    if result.decision == Decision.REVIEW and any(r.startswith("needs_local_vet:") for r in result.reasons):
        action_hint = (
            "Upstream cargo-vet registries have no or stale audits for one or more crates. "
            "Evaluate locally (audit, dev-criteria/trust policy, or close)."
        )
    elif result.decision == Decision.REVIEW:
        action_hint = "Review and merge, or close."
    else:
        action_hint = "Investigate the failure, merge conflict, or stall."
    run_block = f"\n\nFailed verification run: {result.failed_run_url}" if result.failed_run_url else ""
    comment_body = (
        f"@{maintainer} Dependabot PR #{pr_number} is **{result.decision.value}** "
        f"at `{result.head_sha[:12]}` and will not auto-merge. {action_hint}"
        f"{run_block}\n\nReasons:\n{reason_lines}\n\n{marker}"
    )

    bot_comments = _app_comments(client, repo, pr_number, app_bot_login)
    latest = _latest_status_comment(bot_comments)
    already_notified = (
        latest is not None
        and latest[2] == result.decision.value
        and (
            latest[1] == result.head_sha
            or (latest[3] is not None and latest[3] == alert_key)
        )
    )
    if (
        not already_notified
        and latest is not None
        and latest[2] == Decision.BLOCKED.value
        and result.decision == Decision.REVIEW
        and alert_reasons
    ):
        prev_reasons = _extract_comment_reason_lines(str(latest[0].get("body", "")))
        if set(alert_reasons).issubset(prev_reasons):
            deps_verified = False
            if latest[4] is not None:
                deps_verified = latest[4] == deps_digest
            elif latest[3] is not None:
                # Reconstruct the legacy `:key=` digest over the recorded Blocked reasons and current deps
                # to positively prove dependency names, versions, and update types are unchanged.
                deps_verified = (
                    _alert_key(Decision.BLOCKED, tuple(sorted(prev_reasons)), result.deps)
                    == latest[3]
                )
            if deps_verified:
                already_notified = True

    if not already_notified:
        client.request_json(
            "POST",
            f"repos/{repo}/issues/{pr_number}/comments",
            {"body": comment_body},
        )
        action = "alerted maintainer"
    elif str(latest[0].get("body", "")) != comment_body and latest[0].get("id") is not None:
        client.request_json(
            "PATCH",
            f"repos/{repo}/issues/comments/{int(latest[0]['id'])}",
            {"body": comment_body},
        )
        action = "updated alert comment (no re-ping)"
    else:
        action = "labels synced (already alerted)"

    _sync_bot_labels(client, repo, pr_number, result.existing_labels, desired_labels, ensured_labels)
    return dataclasses.replace(result, applied_action=action)


def reconcile_all(
    client: GitHubClient,
    policy: dict[str, Any],
    *,
    apply: bool = False,
    only_repos: set[str] | None = None,
    now_utc: dt.datetime | None = None,
    mergeable_retry_delay_s: float = 2.0,
) -> tuple[list[EvaluationResult], list[str]]:
    """Evaluate (and optionally act on) configured repositories, isolating per-repo/PR errors."""
    validate_policy(policy)
    results: list[EvaluationResult] = []
    errors: list[str] = []
    ensured_labels: set[tuple[str, str]] = set()
    enforce = apply and policy["mode"] == "enforce"

    for repo, repo_cfg in policy["repositories"].items():
        if only_repos and repo not in only_repos:
            continue
        merges_in_repo = 0
        repo_halted = False
        try:
            default_branch = str(repo_cfg["default_branch"])
            expected_sha_re = sha_regex_for_format(str(repo_cfg["object_format"]))
            ref_data = client.get_json(f"repos/{repo}/git/ref/heads/{default_branch}")
            live_main_sha = str((ref_data.get("object") or {}).get("sha", ""))
            if not expected_sha_re.fullmatch(live_main_sha):
                raise RuntimeError(
                    f"object_format mismatch on {repo}: configured {repo_cfg['object_format']}, "
                    f"live {default_branch} SHA={live_main_sha!r}"
                )
            workflows = client.paginate_envelope(f"repos/{repo}/actions/workflows", "workflows")
            wf_ids = {
                str(wf["path"]): int(wf["id"])
                for wf in workflows
                if wf.get("state") == "active"
            }
            open_prs = client.paginate(f"repos/{repo}/pulls?state=open&base={default_branch}")
        except Exception as exc:
            err_msg = f"{repo}: repository API preflight failed ({type(exc).__name__}: {exc})"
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
            pr_num: int | None = None
            pr_url = ""
            pr_head = ""
            try:
                if not isinstance(summary, dict):
                    raise TypeError(f"Expected dict PR summary, got {type(summary).__name__}")
                user = summary.get("user") or {}
                if user.get("id") != policy["dependabot_bot_id"]:
                    continue
                pr_num = int(summary["number"])
                pr_url = str(summary.get("html_url", ""))
                pr_head = str((summary.get("head") or {}).get("sha", ""))
                if repo_halted:
                    results.append(
                        EvaluationResult(
                            repo=repo,
                            pr_number=pr_num,
                            pr_url=pr_url,
                            ecosystem=None,
                            head_sha=pr_head,
                            decision=Decision.UNKNOWN,
                            reasons=("repo_halted_after_earlier_incident",),
                            next_action="Inspect earlier controller error for this repository",
                        )
                    )
                    continue
                full_pr = client.get_json(f"repos/{repo}/pulls/{pr_num}")
                ev = evaluate_pr(
                    client,
                    policy,
                    repo,
                    full_pr,
                    live_main_sha,
                    wf_ids,
                    now_utc=now_utc,
                    mergeable_retry_delay_s=mergeable_retry_delay_s,
                )
                if enforce:
                    outcome = apply_decision(
                        client,
                        policy,
                        ev,
                        merges_in_repo,
                        ensured_labels,
                        now_utc=now_utc,
                    )
                    ev = outcome.result
                    if outcome.merge_consumed:
                        merges_in_repo += 1
                    if outcome.error:
                        errors.append(outcome.error)
                    if outcome.halt_repo:
                        repo_halted = True
                results.append(ev)
            except RateLimitError as exc:
                err_msg = f"{repo}#{pr_num}: rate limit reached, halting repo ({exc})"
                errors.append(err_msg)
                repo_halted = True
                results.append(
                    EvaluationResult(
                        repo=repo,
                        pr_number=pr_num,
                        pr_url=pr_url,
                        ecosystem=None,
                        head_sha=pr_head,
                        decision=Decision.UNKNOWN,
                        reasons=("rate_limit_exhausted",),
                        next_action="Retry on next scheduled sweep",
                    )
                )
            except Exception as exc:
                err_msg = f"{repo}#{pr_num}: PR reconciliation failed ({type(exc).__name__}: {exc})"
                errors.append(err_msg)
                results.append(
                    EvaluationResult(
                        repo=repo,
                        pr_number=pr_num,
                        pr_url=pr_url,
                        ecosystem=None,
                        head_sha=pr_head,
                        decision=Decision.UNKNOWN,
                        reasons=(f"pr_evaluation_error:{type(exc).__name__}",),
                        next_action="Inspect controller logs and retry on next sweep",
                    )
                )
    return results, errors


def _md_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("\n", " ")


def render_markdown_summary(
    policy_digest: str,
    effective_mode: str,
    results: list[EvaluationResult],
    errors: list[str] | None = None,
) -> str:
    err_list = errors or []
    lines = [
        "## Dependabot Reconciliation Summary",
        "",
        f"- Effective mode: `{_md_escape(effective_mode)}`",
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
            "| Repository | PR | Ecosystem | Decision | Reasons | Action / Evidence |",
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
        action = _md_escape(r.applied_action or r.next_action)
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
    parser = argparse.ArgumentParser(description="Reconcile Dependabot PRs across RefineID repos.")
    parser.add_argument(
        "--policy",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "policy" / "dependabot-policy.json",
    )
    parser.add_argument(
        "--repo",
        action="append",
        dest="repos",
        default=None,
        help="Limit reconciliation to specific full repo name(s), e.g. refineid/core",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Execute authorized merges, rebases, and alerts (requires policy mode=enforce).",
    )
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    raw_policy = args.policy.read_bytes()
    policy_digest = hashlib.sha256(raw_policy).hexdigest()
    policy = json.loads(raw_policy.decode("utf-8"))
    validate_policy(policy)
    effective_mode = "enforce" if (args.apply and policy["mode"] == "enforce") else "dry-run"

    only_repos: set[str] | None = set(args.repos) if args.repos else None
    if only_repos:
        unknown = sorted(only_repos - set(policy["repositories"].keys()))
        if unknown:
            raise SystemExit(f"Unconfigured repository argument(s): {', '.join(unknown)}")

    client = GhCliClient()
    results, errors = reconcile_all(
        client, policy, apply=(effective_mode == "enforce"), only_repos=only_repos
    )
    summary = render_markdown_summary(policy_digest, effective_mode, results, errors)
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
