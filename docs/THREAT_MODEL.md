# Ratchet Threat Model & Honesty Guardrails

Ratchet is designed under an **untrusted PR branch** threat model: every pull request diff, scanner payload, inline suppression, and external GitHub context is treated as potentially adversarial and validated fail-closed.

---

## 1. Trust Boundaries & Attacker Capabilities

| Trust Zone | Authority & Assets | Attacker Capabilities |
| --- | --- | --- |
| **Untrusted PR Branch** | PR code diff, modified `.github/workflows/`, `.ratchet.yml`, `baseline.json`, `waivers.yml`, and raw scanner SARIF/JSON outputs | Can introduce vulnerabilities, tamper with baseline/policy files, inject inline ignore directives / `.trivyignore`, craft oversized/malformed SARIF, or embed workflow-command / Markdown payloads in filenames or messages |
| **Fork & Bot PR Execution Context** | Read-only `GITHUB_TOKEN`, untrusted fork head repo, `dependabot[bot]` / `renovate[bot]` PRs | Cannot access repo secrets; must be prevented from triggering privileged `pull-requests: write`, `security-events: write`, or AWS OIDC role assumptions |
| **Merged Target Branch (`origin/<target>`)** | Authoritative `.ratchet.yml`, `.github/ratchet/baseline.json`, `.github/ratchet/waivers.yml`, and optional migration map (`baseline.DefaultMigrationMapPath`) | Protected by branch protection and `.github/CODEOWNERS`; read exclusively via `git show origin/<target>:...` (`internal/gitctx/`) without checking out PR refs |
| **GitHub Actions Runner & Secrets Boundary** | Ephemeral runner, `GITHUB_TOKEN`, `SHA256SUMS`-verified `ratchet` binary, and workflow job `permissions` | Isolated via top-level `permissions: {}`, least-privilege job scopes (`.github/workflows/gate.yml`), 40-char SHA pins, `persist-credentials: false`, and `env:`-only context passing |
| **AWS IAM / S3 Evidence Boundary** | Live OIDC trust policy inspection (`iam:GetRole` in `internal/cloud/aws/verifier.go`) and immutable S3 receipt sink (`s3:PutObject` in `internal/cloud/aws/s3.go`) | Gated on non-fork events; fails closed when `aws.require: true` and skips gracefully (`cloud_status=skipped`) when offline or on fork PRs |

---

## 2. Threat & Mitigation Matrix (T1–T10)

| ID | Threat / Attack Vector | Mitigation & Code Path | Exit Code / Outcome |
| --- | --- | --- | --- |
| **T1** | **Baseline tampering or deletion on a PR branch** | `BaselineFile.Verify` (`internal/baseline/store.go`) validates Schema v2, canonical sort, and constant-time `integrity_hash`; `baseline.VerifyMonotonicSubset` (`internal/baseline/subset.go`) enforces $B_{\text{PR}} \subseteq B_{\text{merge\_base}}$; `CheckBaselineLifecycle` (`internal/gitctx/bootstrap.go`) inspects `git log` history and `RATCHET_INITIALIZED` to block baseline deletion | Exit Code `2` (`ExitIntegrityFail`) |
| **T2** | **PR-branch `.ratchet.yml` policy downgrade or `waivers.yml` spoofing** | `cmd/ratchet/check_cmd.go` reads `.ratchet.yml`, `.github/ratchet/baseline.json`, and `.github/ratchet/waivers.yml` exclusively from `origin/<target>` via `git show` (`internal/gitctx/`), ignoring PR-branch edits | PR policy edits ignored; target authority enforced |
| **T3** | **Secret leakage via Gitleaks/scanner SARIF payloads** | `internal/ingest/` hashes secret match material immediately with SHA-256 on ingest; plaintext secrets are never stored in `model.Finding` structs, `receipt.json`, SARIF outputs, annotations, or logs | Zero plaintext secret persistence |
| **T4** | **SARIF/YAML decompression bombs, path traversal (`..`), and oversized payloads** | `internal/ingest/guard.go` enforces `io.LimitReader` byte caps (`DefaultMaxSARIFBytes` = 16 MiB, `HardMaxSARIFBytes` = 64 MiB, `MaxYAMLBytes` = 1 MiB), result ceilings (`DefaultMaxResults` = 25,000, `HardMaxResults` = 100,000), `MaxStringLen` (4,096 bytes), and POSIX path/symlink sanitization (`ErrPathTraversal`) | Exit Code `3` (`ExitScannerError`) |
| **T5** | **GitHub Actions workflow command injection & Markdown/mention abuse** | `internal/emit/sanitizer.go` URL-encodes `%` (`%25`), `\r` (`%0D`), `\n` (`%0A`), `:` (`%3A`), and `,` (`%2C`) in workflow commands, escapes HTML, neutralizes `@mentions` and `#issue` / `gh-` references, and strips bidi/zero-width Unicode (`StripDangerousUnicode`) | Neutralized annotations & PR comments |
| **T6** | **Fork & Dependabot PR privilege escalation** | `.github/workflows/gate.yml` isolates `pull-requests: write` and `security-events: write` into separate non-fork jobs; `internal/emit/` skips comment API calls on `IsFork` / bot authors; AWS credential steps gate on `!github.event.pull_request.head.repo.fork` (`head.repo.full_name == github.repository`) | Safe read-only execution without token errors |
| **T7** | **Inline suppression & ignore-file bypasses** | `policy.AuditRepoSuppressions` (`internal/policy/suppressions.go`) audits unified `git diff` additions for inline zizmor/checkov ignore directives, `.trivyignore`, and `.gitleaksignore` against `suppressions.max_new` | Exit Code `1` (`ExitRegressions`) when `max_new` exceeded |
| **T8** | **Unbounded waiver accumulation or permanent debt laundering** | `policy.ParseWaivers` (`internal/policy/waivers.go`) enforces target-branch-only waivers, count caps, `DefaultMaxWaiverLifetimeDays` (90 days), and hard re-blocking when `expires_on < TodayUTC` | Exit Code `1` (`ExitRegressions`) on expired waivers |
| **T9** | **Supply-chain tampering of Ratchet binaries or third-party Actions** | `action/action.yml` verifies `SHA256SUMS` before executing downloaded binaries; `.github/workflows/` and `action/` pin every external `uses:` to a 40-char commit SHA; `.github/workflows/release.yml` emits SLSA build provenance (`actions/attest-build-provenance`); `cmd/ratchet/ci_workflow_test.go` enforces invariants in CI | Tampered artifacts or unpinned actions fail CI |
| **T10** | **Scanner crash / partial execution false-negative bypass** | `internal/engine/evaluator.go` fails closed in `enforce` mode when a required scanner is missing or failed; `warn` and `shadow` modes degrade explicitly via `tool_statuses` telemetry and never mark unverified debt as resolved | Exit Code `3` (`ExitScannerError`) in `enforce` mode |

---

## 3. Known Structural Limitations & Edge Cases

1. **Pass 2 Substitution Limit (`internal/match/pass2_3.go`)**:
   - After Pass 1 exact `(PrimaryKey, DetailHash)` pairing, Pass 2 pairs residual findings sharing the same `PrimaryKey` 1-to-1 in deterministic source-line/column order (`comparePass2Findings`).
   - If multiple simultaneous edits occur within the same structural anchor (`PrimaryKey`), source-order pairing can swap which finding is classified as `ClassLegacyModified` versus `ClassNew` / `UnconsumedBaseline`.
2. **Unmapped Rename Behavior (`internal/gitctx/renames.go`)**:
   - Automatic rename tracking uses `git diff --find-renames=90%` (`similarityPct = 90`).
   - Major refactors below the `90%` similarity threshold, or cross-file splits/extractions, appear as resolved debt on the old path plus net-new findings on the new path unless explicitly mapped via `origin/<target>`'s `migration-map.json` (`baseline.DefaultMigrationMapPath`).

---

## 4. Explicit Non-Goals & Honesty Guardrails

- **Pre-Merge Gate Only (Not Runtime Kernel Containment)**: Ratchet is a deterministic pre-merge CI security ratchet and evidence gate. It does **not** provide runtime kernel, filesystem, or process containment sandboxing (such as CellBlock). Its `R004` rule (`internal/rules/r004_agent.go`) verifies static workflow configuration of containment actions and does not verify runtime kernel enforcement.
- **Not a Replacement for Upstream Scanners**: Ratchet aggregates, normalizes, and ratchets outputs from upstream scanners (`zizmor`, Checkov, Trivy, Gitleaks) alongside its targeted built-in rules (`internal/rules/`); it does not replace dedicated SAST, SCA, or secret-scanning engines.
- **Not an Automated Vulnerability Auto-Fixer**: Ratchet blocks regressions, tracks monotonic burn-down, and emits deterministic diagnostics, receipts, and SARIF; it does not rewrite application code or workflows automatically.
- **Evidence Generation, Not Compliance Certification**: Generated receipts (`decision_hash`), S3 evidence objects, and SOC 2 / control mappings provide verifiable technical evidence as a mapping for auditor review and do not constitute formal compliance certification; control IDs (`CC6.1`, `CC7.1`, `CC7.2`, `CC8.1`) must be verified with a qualified auditor prior to client compliance use.
- **Self-Gate Dogfooding vs. Client SHA Pinning**: `.github/workflows/ratchet-gate.yml` intentionally builds and runs `./bin/ratchet` from the PR's own source for self-dogfooding, whereas client repositories must pin `Kesab2909/ratchet/.github/workflows/gate.yml@<commit-sha>` and `Kesab2909/ratchet/action@<commit-sha>` by full 40-character commit SHA.
