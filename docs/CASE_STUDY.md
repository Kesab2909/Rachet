# Ratchet Architecture & Benchmark Case Study

> _Note: This is a lab and public-repository technical study (not a paid or external client engagement). All SOC 2 control mappings (`CC6.1`, `CC7.1`, `CC7.2`, `CC8.1`) are for auditor review only and do not constitute compliance certification._

## 1. Problem Statement
Engineering teams adopting security scanners (`zizmor`, Checkov, Trivy, Gitleaks) on brownfield repositories face two recurring failure modes:
- **Alert fatigue & broken builds**: Enabling strict blocking on legacy debt halts unrelated pull requests, while disabling blocking permits net-new regressions.
- **Unverifiable CI decisions**: Raw SARIF uploads lack monotonic baseline integrity, target-branch policy authority, and tamper-evident receipts for audit review.

Ratchet solves this with a deterministic pre-merge security ratchet that tracks existing debt by structural anchor (`PrimaryKey` + `DetailHash`), blocks only net-new regressions, escalations, expired waivers, and unapproved suppressions, and emits deterministic `decision_hash` receipts.

## 2. Architecture Summary
- **Single Static Binary (`CGO_ENABLED=0`)**: Zero runtime dependencies across Linux, macOS, and Windows, distributed via `v1.0.2` with `SHA256SUMS` verification (`03cbb283b4ae7e31a0c9e91ece8ba12811b7a7d3c64052dae6ce37857dadc936`) and SLSA build provenance attestation ([`.github/workflows/release.yml`](../.github/workflows/release.yml)).
- **Target-Branch Authority & Fail-Closed Guards**: Reads `.ratchet.yml`, `.github/ratchet/baseline.json`, `waivers.yml`, and `migration-map.json` strictly from `origin/<target>`, rejects baseline tampering or deletion (`Exit Code 2`), and sanitizes PR comments and annotations.
- **Keyless OIDC Evidence Sink**: On `push` to `refs/heads/main`, [`.github/workflows/proof.yml`](../.github/workflows/proof.yml) authenticates via keyless GitHub OIDC (`repo:Kesab2909@184584927/ratchet@1498970206:ref:refs/heads/main`) to `ratchet-ci-verifier` and persists SHA-256-verified proof bundles to S3 ([`49837445133`](https://github.com/Kesab2909/ratchet/actions/runs/49837445133), [`49936306146`](https://github.com/Kesab2909/ratchet/actions/runs/49936306146)).

## 3. Verified Proofs & Hosted-Runner Benchmark Results
All metrics below are directly recorded in [`VERIFIED.md`](../VERIFIED.md):

- **37/37 Automated Proof Stages (`proof/run_proof.sh`)**: Core invariants (`S01`–`S18`) and `ratchet-lab` acceptance scenarios (`L01`–`L19`, including fork/Dependabot read-only safety, `merge_group` base SHA evaluation, and `scope: full` drift detection) pass deterministically.
- **Cross-OS `decision_hash` Equality ([`49844856946`](https://github.com/Kesab2909/ratchet/actions/runs/49844856946), [`49936306123`](https://github.com/Kesab2909/ratchet/actions/runs/49936306123))**: Identical `decision_hash` verified across `ubuntu-latest`, `macos-latest`, and `windows-latest`.
- **10-Run Hosted-Runner Benchmark (`ubuntu-latest`, [`49929767343`](https://github.com/Kesab2909/ratchet/actions/runs/49929767343))**:

| Component | Median (ms) | p95 (ms) | Share of Gate |
| --- | ---: | ---: | ---: |
| **Upstream Scanners** (`zizmor@1.5.2`, `trivy@v0.77.0`, `gitleaks@v8.30.1`, `checkov@3.4.15`) | `3758.801` | `3985.321` | `98.93%` |
| **Ratchet Check** (`./bin/ratchet check`) | `40.779` | `124.737` | `1.07%` |
| **Total End-to-End Gate** | `3801.046` | `4025.634` | `100.00%` |
