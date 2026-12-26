# RefineID `.github`

Organization-wide GitHub configuration and central dependency-update automation for the RefineID repositories, licensed under [Apache-2.0](LICENSE).

## What lives here

- [profile/README.md](profile/README.md) — Public organization profile shown on `https://github.com/refineid`.
- [.github/workflows/dependabot-controller.yml](.github/workflows/dependabot-controller.yml) — Scheduled (every 3 hours) and manually dispatchable central Dependabot reconciliation, triage, and guarded auto-merge controller.
- [policy/dependabot-policy.json](policy/dependabot-policy.json) — Declarative per-repository and per-ecosystem policy (allowlists, sensitive package patterns, cooldowns, verifier workflows, and `cargo-vet` store paths).
- [scripts/dependabot_reconcile.py](scripts/dependabot_reconcile.py) — Fail-closed reconciliation engine with semantic lockfile/manifest verifiers, CAS branch updates, `cargo-vet` artifact verification, and deduplicated maintainer alerts.
- [scripts/test_dependabot_reconcile.py](scripts/test_dependabot_reconcile.py) — Unit and security denial test suite covering every verifier, race condition, and escalation path.
- [.github/workflows/dependabot-overdue.yml](.github/workflows/dependabot-overdue.yml) — Weekly safety net flagging open Dependabot PRs that have aged without resolution.
- [.github/workflows/test.yml](.github/workflows/test.yml) and [.github/workflows/codeql.yml](.github/workflows/codeql.yml) — CI verification for this repository.

## Documentation

- **[Dependabot & `cargo-vet` Automation Architecture and Debugging Guide](docs/dependabot-automation.md)** — Full design reference, trust boundaries, evaluation pipeline, CAS `update-branch` flow, `cargo-vet` 3-class upstream triage and `imports.lock` artifact refresh, label/alert contract, troubleshooting playbook, and repository onboarding steps.

## Running the test suite locally

The controller has zero third-party runtime dependencies (Python standard library only, with optional PyYAML compatibility tested alongside the built-in fallback YAML parser):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -v
```

To run a read-only dry-run against a single target repository (requires a token with read access to PRs, contents, issues, and Actions):

```bash
GH_TOKEN="$(gh auth token)" PYTHONDONTWRITEBYTECODE=1 \
  python3 scripts/dependabot_reconcile.py --repo refineid/core
```

Writes (`--apply`) are only executed when explicitly passed (in CI, exclusively from the `main`-only `automerge` GitHub Environment).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
