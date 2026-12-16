# Ratchet Architecture & Design Specification

Ratchet is a single-binary, CI-agnostic pre-merge security gate that enforces **monotonic baseline debt burn-down** across pull requests, merge queues, and default-branch pushes. All untrusted inputs (PR branch configs, scanner outputs, inline suppressions, and GitHub contexts) are validated fail-closed.

---

## 1. System Overview & Threat Boundaries

Ratchet executes as a deterministic six-stage pipeline with strict trust boundaries between the **authoritative target branch** (`origin/<target>`), the **untrusted PR/head commit**, and **external scanner outputs**:

```text
  [Untrusted Scanners: zizmor / checkov / trivy / gitleaks]
                      │  (bounded JSON/SARIF, path-sanitized)
                      ▼
  1. Hostile-Input Ingestion & Normalization  (internal/ingest/)
                      │
                      ▼
  2. Structural Anchor Extraction             (internal/model/, internal/rules/)
                      │  (PrimaryKey + DetailHash, line-number-independent)
                      ▼
  3. Zero-Checkout Git Context & Rename Map   (internal/gitctx/)
                      │  (reads .ratchet.yml & baseline.json from origin/<target>)
                      ▼
  4. Two-Level Multiplicity Matching          (internal/match/)
                      │  (Pass 1 Exact -> Pass 2 Legacy-Modified -> Pass 3 Surplus/Deficit)
                      ▼
  5. Set-Algebra Decision Engine              (internal/engine/)
                      │  (waivers, suppressions, scope guards, decision_hash)
                      ▼
  6. Output Sanitization & Evidence Emission  (internal/emit/, internal/cloud/aws/)
                      │  (workflow annotations, PR comments, SARIF, receipt.json, S3)
```

### Trust Boundaries
1. **Target-Branch Governance Authority (`cmd/ratchet/check_cmd.go`, `internal/gitctx/`)**: `.ratchet.yml`, `.github/ratchet/baseline.json`, `.github/ratchet/waivers.yml`, and optional migration maps (`baseline.DefaultMigrationMapPath`) are read from `origin/<target>` via `git show` without checking out untrusted PR refs.
2. **Hostile Scanner Ingestion (`internal/ingest/`)**: Scanner SARIF/JSON files are bounded in size, checked against symlink/path-traversal escapes (`..`, absolute paths, drive letters), and sanitized before rendering.
3. **Output & Credential Isolation (`internal/emit/`, `internal/cloud/aws/`)**: GitHub workflow commands (`::error`, `::warning`) escape `%`, `\r`, `\n`, and `::`; Markdown comments strip HTML tags and `@mentions`; fork and bot PRs skip PR comment writes and AWS OIDC role assumptions.

### Canonical CLI Exit Codes (`internal/model/types.go`)
| Exit Code | Constant | Label | Meaning |
| --- | --- | --- | --- |
| `0` | `ExitPass` | `pass` | Clean PR, shadow/warn mode, or degraded non-enforce scanner |
| `1` | `ExitRegressions` | `regressions` | Blocking net-new regressions, escalated legacy-modified findings, expired waivers, or blocked inline suppressions |
| `2` | `ExitIntegrityFail` | `integrity_fail` | Baseline, waiver, or policy integrity failure (e.g., `B_PR` not a subset of `B_merge_base`, deleted baseline, `integrity_hash` mismatch) |
| `3` | `ExitScannerError` | `scanner_error` | Missing, malformed, or failed scanner output in `enforce` mode |
| `4` | `ExitConfigError` | `config_error` | Invalid `.ratchet.yml` or malformed CLI flags / hook inputs |
| `5` | `ExitInternalError` | `internal_error` | Unexpected internal error |

---

## 2. Set-Algebra Decision Model & Multiplicity Accounting

Ratchet models security debt as a **multiset** (bag) keyed by `(PrimaryKey, DetailHash)` rather than fragile line numbers.

### Formal Set Definitions
- **$B_{\text{merge\_base}}$**: Baseline multiset on the merge-base commit (`TargetBaseline` at merge-base).
- **$B_{\text{PR}}$**: Optional baseline multiset on the PR head (`PRBaseline`), used when a PR legitimately burns down debt.
- **$R_{\text{curr}}$**: Current normalized findings produced by scanners and built-in rules (`internal/rules/`) on `HEAD`.
- **$R_{\text{new}}$**: Net-new findings not matched to any slot in $B_{\text{merge\_base}}$ (after rename remapping via `internal/gitctx/`).
- **$D_{\text{resolved}}$**: Unconsumed baseline slots (`UnconsumedBaseline`) proven absent on `HEAD` under `scope: full` with healthy scanners (`ScannerOK`).
- **$D_{\text{remaining}}$**: Remaining active debt (`Legacy` + `LegacyModified` slots).

### Monotonic Subset Invariant (`internal/baseline/subset.go`)
When a PR modifies `baseline.json`, `baseline.VerifyMonotonicSubset` enforces:
$$B_{\text{PR}} \subseteq B_{\text{merge\_base}}$$
Specifically, no `(PrimaryKey, DetailHash)` entry in $B_{\text{PR}}$ may exceed its multiplicity `Count` in $B_{\text{merge\_base}}$ (outside explicitly verified burn-down or migration-map rules), preventing PR authors from laundering new findings into the baseline.

### Three-Pass Deterministic Matching (`internal/match/pass1.go`, `internal/match/pass2_3.go`)
1. **Pass 1 — Exact Pairing (`RunPass1`)**:
   - Builds a multiplicity pool keyed by `ExactKey{PrimaryKey, DetailHash}` (`BaselineSlot`).
   - Pairs each current finding with an exact `(PrimaryKey, DetailHash)` slot, decrementing `RemainingCount` and classifying the finding as `ClassLegacy`.
2. **Pass 2 — Source-Ordered Legacy-Modified Pairing (`MatchAll`)**:
   - Residual findings sharing a `PrimaryKey` with remaining unconsumed `BaselineSlot`s are sorted deterministically (`comparePass2Findings`) and paired 1-to-1 with unit slots.
   - Classifies paired findings as `ClassLegacyModified` and evaluates `Severity.EscalatedOver` against the baseline slot's severity; severity escalations block in `enforce` mode.
3. **Pass 3 — Surplus & Deficit Classification**:
   - Unpaired residual findings are classified as `ClassNew` ($R_{\text{new}}$).
   - Baseline slots with `RemainingCount > 0` are emitted as `UnconsumedBaseline` ($D_{\text{resolved}}$ when `effectiveScope == ScopeFull` and scanners are healthy).

### Cryptographic Integrity & Decision Hashes
- **`integrity_hash` (`internal/baseline/store.go`)**: `ComputeIntegrityHash` validates every `model.BaselineEntry`, sorts entries canonically (`model.CompareBaselineEntries`), encodes canonical JSON, and computes the lowercase 64-char SHA-256 hex digest. `BaselineFile.Verify` checks Schema v2, entry count, canonical ordering, and compares `integrity_hash` using `subtle.ConstantTimeCompare`.
- **`decision_hash` (`internal/engine/hash.go`)**: `ComputeDecisionHash` hashes `DecisionHashInput` (`TargetTreeSHA`, `HeadTreeSHA`, `PolicyHash`, `BaselineIntegrityHash`, `ScannerVersions`, `Verdict`, `ExitCode`, sorted `NewRegressions`, `LegacyModified`, and `ResolvedDebt`) via `model.CanonicalJSON` + SHA-256. Ephemeral run metadata (timestamps, `RunURL`, durations) is explicitly excluded so identical repo states produce identical `decision_hash` values.

---

## 3. Cross-File Ripple Trade-Offs: `scope: changed` vs. `scope: full`

Ratchet supports two evaluation scopes in `internal/engine/evaluator.go`:
- **`scope: changed` (Default for PRs)**: Evaluates findings whose anchored file path is in the PR's changed-file set (`git diff --name-only`).
  - **Why**: Prevents unrelated legacy or newly-surfaced scanner noise in untouched files from blocking an author's PR.
  - **Cross-File Ripple Trade-Off**: Modifying a shared module, Terraform variable, Helm values file, or reusable workflow can introduce a security regression in an **untouched** downstream caller file. Because that caller file is not in `changed`, `scope: changed` intentionally defers it.
- **`scope: full` (Default-Branch & `ratchet tighten` Closure)**:
  - `engine.Evaluate` **never** computes `resolved_debt` ($D_{\text{resolved}}$) under `scope: changed` (Threat T10: partial-scope burn-down inflation).
  - Running `ratchet check --scope full` (and `ratchet tighten` in `cmd/ratchet/tighten_cmd.go`) on `main` asynchronously catches cross-file ripple regressions and burns down verified resolved debt across the entire repository.

---

## 4. 4-Step Non-Circular Release Checksum & Provenance Protocol

A self-referential release workflow deadlocks if it tries to verify or download its own release tag (`action/action.yml`) before `SHA256SUMS` and release archives exist. Ratchet eliminates circularity across `.github/workflows/release.yml` and `action/action.yml` using a strict 4-step protocol:

1. **Reproducible Cross-Platform Build (`Makefile`, `.github/workflows/release.yml`)**:
   - The read-only `build-and-verify` job (`permissions: contents: read`) validates `RELEASE_TAG` against `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$` and builds `CGO_ENABLED=0` binaries with `-trimpath` and deterministic `LDFLAGS` for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, and `windows/amd64`.
2. **Offline Binary Self-Verification (Zero Remote Tag Fetch)**:
   - The newly built `./bin/ratchet` binary is verified offline via `./bin/ratchet version --json`, the 18-stage proof harness (`proof/run_proof.sh` with `RATCHET_BIN=./bin/ratchet`), and `./bin/ratchet doctor --target main` without querying GitHub Releases.
3. **Canonical `SHA256SUMS` Generation & Pre/Post-Artifact Verification**:
   - `make release-artifacts` generates `dist/SHA256SUMS` over all `.tar.gz` and `.zip` archives. Both `build-and-verify` (before `actions/upload-artifact`) and `publish-release` (after `actions/download-artifact`) execute `sha256sum -c SHA256SUMS` fail-closed.
4. **SLSA Build Provenance Attestation & Release Publication**:
   - The isolated `publish-release` job (`permissions: contents: write, id-token: write, attestations: write`) generates SLSA build provenance via `actions/attest-build-provenance` and publishes the archives + `SHA256SUMS` via `softprops/action-gh-release`.
   - Downstream consumers using `action/action.yml` download the published archive and `SHA256SUMS` and verify `sha256sum -c` (or `shasum -a 256 -c`) before executing `ratchet`.

---

## 5. Live Cloud Trust Verification & Evidence Sink Architecture

Ratchet integrates optional live AWS verification and immutable audit persistence in `internal/cloud/aws/`:
- **Live IAM OIDC Trust Verification (`internal/cloud/aws/verifier.go`)**:
  - `ResolveClients` skips gracefully (`cloud_status=skipped`) when offline or on fork PRs (`IsFork == true`), unless `aws.require: true` is set in `.ratchet.yml` (fail-closed).
  - For configured `verify_oidc_roles`, Ratchet calls `iam:GetRole` (`IAMClient.GetRole`) and inspects the live `AssumeRolePolicyDocument` (`R001-LIVE`) to detect mutable `sub` / wildcard conditions lacking immutable `token.actions.githubusercontent.com:repository_id` or `repository_owner_id` bindings.
- **Deterministic S3 Decision Receipt Sink (`internal/cloud/aws/s3.go`)**:
  - When `evidence_bucket` (or `RATCHET_EVIDENCE_BUCKET`) is configured with valid AWS credentials, `UploadReceipt` persists the canonical decision receipt via `s3:PutObject` (`S3Client.PutObject`) to:
  - Note on `ratchet evidence` (`internal/evidence/collector.go`): SOC 2 Trust Services Criteria output is a technical mapping for auditor review only; control IDs (`CC6.1`, `CC7.1`, `CC7.2`, `CC8.1`) must be verified with a qualified auditor prior to client compliance use.
    `s3://<bucket>/evidence/<repo>/<YYYY-MM>/<decision_hash>.json`
