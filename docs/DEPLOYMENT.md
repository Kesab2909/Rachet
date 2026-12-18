# Ratchet Deployment, CODEOWNERS & Rulesets Runbook

This runbook covers onboarding repositories onto Ratchet, locking down governance artifacts via `.github/CODEOWNERS` and GitHub Rulesets, configuring GitHub Actions permissions, provisioning optional AWS OIDC + S3 evidence infrastructure, and running day-2 operations.

---

## 1. Repository Onboarding (`ratchet baseline init` & `RATCHET_INITIALIZED`)

1. **Generate initial baseline & starter policy**:
   ```bash
   ratchet baseline init --target main
   ```
   This creates `.github/ratchet/baseline.json` (Schema v2 with canonical `integrity_hash`) and `.ratchet.yml` (defaulting to `shadow` mode). You can also start from `templates/ratchet.yml` and `templates/waivers.yml`.
2. **Add the caller workflow**:
   Copy `action/caller-template.yml` into your target repository's `.github/workflows/` directory (or invoke the reusable workflow `.github/workflows/gate.yml` via `workflow_call` pinned to a 40-char commit SHA).
3. **Commit governance files to `main`**:
   ```bash
   git add .ratchet.yml .github/ratchet/baseline.json .github/workflows/ratchet.yml
   git commit -m "chore(security): onboard Ratchet pre-merge security gate"
   git push origin main
   ```
4. **Arm anti-deletion history protection (`RATCHET_INITIALIZED`)**:
   In GitHub **Settings -> Secrets and variables -> Actions -> Variables**, create repository variable:
   - `RATCHET_INITIALIZED` = `true`
   When set, `CheckBaselineLifecycle` (`internal/gitctx/bootstrap.go`) fails closed with Exit Code `2` (`ExitIntegrityFail`) if `.github/ratchet/baseline.json` is missing on `origin/main` (even after a squashed history rewrite).
5. **Install local pre-push hook (optional for developers)**:
   ```bash
   make install-hooks
   ```
   This installs `scripts/pre-push-hook.sh` to `.git/hooks/pre-push` without overwriting an existing custom hook unless `FORCE_HOOKS=1` is passed.

---

## 2. `.github/CODEOWNERS` Protection

Protect all Ratchet governance, baseline, waiver, and workflow files so no PR can bypass security review:

```text
/.ratchet.yml                      @security-team
/.github/ratchet/baseline.json     @security-team
/.github/ratchet/waivers.yml       @security-team
/.github/ratchet/migration-map.json @security-team
/.github/workflows/                @security-team
/.github/CODEOWNERS                @security-team
```

See `.github/CODEOWNERS` and `templates/CODEOWNERS.ratchet` for the repository's live configuration.

---

## 3. GitHub Branch Protection & Repository Rulesets

Configure a Repository Ruleset (or Classic Branch Protection) targeting `main`:

1. **Require a pull request before merging**:
   - Enable **Require review from Code Owners** so edits to `.ratchet.yml`, `.github/ratchet/`, `.github/workflows/`, and `.github/CODEOWNERS` require security-team approval.
2. **Require status checks to pass**:
   - Enable **Require status checks to pass before merging** and **Require branches to be up to date before merging**.
   - Add the Ratchet gate job (`Ratchet Security Gate` from `action/caller-template.yml` / `.github/workflows/gate.yml`, or `Ratchet Pre-Merge Self-Gate` from `.github/workflows/ratchet-gate.yml`) as a required check.
   - Because `action/caller-template.yml` uses path-filter-free triggers with deterministic early-exit on non-relevant diffs, `pull_request` and `merge_group` checks never hang.
3. **Block destructive branch mutations**:
   - Enable **Restrict deletions** and **Block force pushes** on `main`.
4. **Solo Ownership vs. Team Settings**:
   - This repository intentionally uses `enforce_admins: false` and a single CODEOWNER (`@Kesab2909`) for solo maintenance. Team and enterprise repositories should set `enforce_admins: true` and require multi-reviewer CODEOWNERS approval.
5. **Self-Gate Dogfooding vs. Client SHA Pinning**:
   - `.github/workflows/ratchet-gate.yml` intentionally executes `./bin/ratchet` built from the PR's own commit for self-dogfooding. Client repositories must pin `Kesab2909/ratchet/.github/workflows/gate.yml@<commit-sha>` and `Kesab2909/ratchet/action@<commit-sha>` by full 40-character commit SHA.
   - Pass `ratchet_sha256sums_sha256` on `action/action.yml` or `.github/workflows/gate.yml` to pin the downloaded `SHA256SUMS` manifest itself (for `v1.0.2`: `03cbb283b4ae7e31a0c9e91ece8ba12811b7a7d3c64052dae6ce37857dadc936`).
   - Pinned upstream scanner versions & Linux x86_64 SHA-256 digests:
     - `zizmor` `1.5.2` (`zizmor-1.5.2-py3-none-manylinux_2_28_x86_64.whl`): `0c5f656106c430748858ae459c41c9eed09a1e01e5f42015d80c8fe34740d173`
     - `trivy` `v0.77.0` (`trivy_0.77.0_Linux-64bit.tar.gz`): `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`
     - `gitleaks` `v8.30.1` (`gitleaks_8.30.1_linux_x64.tar.gz`): `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`
     - `checkov` `3.4.15` (`checkov-3.4.15-py3-none-any.whl`): `a317eefbf599a08d832dfce6bab33d38bcc229f1abdd3a818b6eccc3ffeb06f0`
   - **Dependabot Note**: Weekly `github-actions` updates in `.github/dependabot.yml` bump pinned GitHub Action SHAs automatically, but hard-coded upstream scanner SHA-256 checksums (`zizmor`, `trivy`, `gitleaks`, `checkov`) must be updated manually whenever scanner versions change.

---

## 4. GitHub Actions Workflow & PR Creation Permissions (`ratchet drift` & `ratchet rollout`)

### Scheduled Drift & Auto-Tighten (`ratchet drift`)
When running scheduled `ratchet drift` / `ratchet tighten` workflows that open automated PRs:
1. Navigate to **Settings -> Actions -> General -> Workflow permissions**.
2. Select **Read repository contents and packages permissions** (least privilege).
3. Check **Allow GitHub Actions to create and approve pull requests** so scheduled workflows can open reviewed `ratchet tighten` PRs without a personal access token.

### Organization-Wide Rollout (`ratchet rollout --org`)
When running `ratchet rollout --org` across multiple repositories, provision a fine-grained PAT or GitHub App installation token with only these scopes:
- **Contents**: Read & Write (to commit `.ratchet.yml`, `.github/ratchet/baseline.json`, and caller workflows)
- **Pull requests**: Read & Write (to open onboarding PRs)
- **Issues**: Read & Write (to post onboarding tracking/status updates)
- **Metadata**: Read (mandatory base scope)

---

## 5. Optional AWS Live OIDC Trust Inspector & S3 Evidence Sink Setup

Ratchet's `internal/cloud/aws/` package inspects live IAM OIDC trust policies (`R001-LIVE` via `iam:GetRole`) and persists deterministic decision receipts (`s3:PutObject`) to S3.

1. **Provision IAM & S3 Foundation (`deploy/aws-terraform/`)**:
   Review `deploy/aws-terraform/main.tf`, `deploy/aws-terraform/variables.tf`, and `deploy/aws-terraform/outputs.tf`, then apply with Terraform to create the S3 evidence bucket and least-privilege verifier role (`role_arn`, `evidence_bucket`, `aws_region`).
2. **Configure GitHub Variables & Secrets**:
   - Repository variable `AWS_REGION` (e.g., `ap-southeast-2`).
   - Optional OIDC role ARN (`vars.AWS_ROLE_ARN` for `.github/workflows/proof.yml` main-branch evidence publishing, or `aws.verify_oidc_roles` in `.ratchet.yml`).
   - Optional `RATCHET_EVIDENCE_BUCKET` (or `aws.evidence_bucket` in `.ratchet.yml`).
3. **Configure `.ratchet.yml` (`aws` block)**:
   ```yaml
   aws:
     region: "ap-southeast-2"
     evidence_bucket: "<evidence_bucket_output>"
     verify_oidc_roles:
       - "<role_arn_output>"
     require: false
   ```
   Fork PRs automatically skip AWS calls (`cloud_status=skipped`) unless `aws.require: true` is set.

---

## 6. Progressive Enforcement Rollout Ladder (`shadow` -> `warn` -> `enforce`) & Day-2 Operations

### Recommended Rollout Schedule
1. **Phase 1 — `shadow` (Days 1–7)**:
   - Set `default_mode: shadow` in `.ratchet.yml` and commit `.github/ratchet/baseline.json`.
   - Ratchet emits SARIF, receipts, and PR comments with Exit Code `0` while teams validate signal quality.
2. **Phase 2 — `warn` (Days 8–21)**:
   - Transition tools to `warn` (or schedule automatic escalation with `enforce_from: "YYYY-MM-DD"` in `.ratchet.yml`).
   - Legacy-modified findings and degraded scanner telemetry surface as non-blocking warnings.
3. **Phase 3 — `enforce` (Day 22+)**:
   - Enable `mode: enforce` on `zizmor`, `checkov`, `trivy`, `gitleaks`, and `suppressions` (`max_new: 0`).
   - Net-new high/critical findings, expired waivers (> 90 days), and unapproved inline suppressions block merges (Exit Code `1`).

### Day-2 Operations & Troubleshooting Exit Codes (`0`–`5`)
- **Burn down resolved debt**: Run `ratchet tighten` (or `ratchet check --scope full` on `main`) to shrink `baseline.json` monotonically.
- **Rebase & rule migrations**: Use `ratchet rebase` / `ratchet migrate` when refactoring across files or consolidating scanner rules.
- **Exit Code Quick Reference**:
  - `0` (`pass`): Gate passed.
  - `1` (`regressions`): Net-new blocking finding, severity escalation, expired waiver, or `suppressions.max_new` exceeded.
  - `2` (`integrity_fail`): Baseline tampering, `B_PR` not a subset of `B_merge_base`, or deleted baseline (`RATCHET_INITIALIZED=true`).
  - `3` (`scanner_error`): Missing/malformed/failed scanner output in `enforce` mode.
  - `4` (`config_error`): Invalid `.ratchet.yml`, CLI flags, or pre-push hook stdin.
  - `5` (`internal_error`): Unexpected internal error.
- **SOC 2 Evidence Note**: `ratchet evidence` provides a technical mapping for auditor review only; control IDs (`CC6.1`, `CC7.1`, `CC7.2`, `CC8.1`) must be verified with a qualified auditor prior to client compliance use.
