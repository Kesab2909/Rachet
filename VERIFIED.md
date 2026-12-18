# Ratchet Auditable Verification Ledger

This ledger records reproducible local and CI verification receipts for **Kesab2909/ratchet** on `main`. Every metric, exit code, `decision_hash`, and GitHub Actions run ID below was directly observed from executed commands.

---

## 1. Verification Metadata & Environment

- **Repository**: `Kesab2909/ratchet`
- **Verified `main` Commit SHA**: `3c548b04ec8fea2d58799faef7282a3dadcad616`
- **Environment**: Linux (`linux/amd64` WSL2), Go `go1.24.0`
- **Binary Version (`./bin/ratchet version --json`)**:
  ```json
  {"version":"1.0.0-dev","commit":"3c548b0","build_date":"2026-12-16T04:07:27Z","go_version":"go1.24.0","os":"linux","arch":"amd64"}
  ```

---

## 2. Complete 37-Stage Automated Proof Matrix (`proof/run_proof.sh`)

Executed via `bash ./proof/run_proof.sh` (`ALL 37/37 PROOF STAGES PASSED IN 22s`):

| Stage | Scope | Observed Exit | `decision_hash` / Marker | Status | Description |
| --- | --- | ---: | --- | --- | --- |
| `S01` | Core | `0` | `exit_only` | `PASS` | Bootstrap shadow mode passes without blocking |
| `S02` | Core | `4` | `exit_only` | `PASS` | Baseline init creates Schema v2 baseline + policy and guards overwrite |
| `S03` | Core | `0` | `exit_only` | `PASS` | Clean PR passes with legacy baselined debt |
| `S04` | Core | `1` | `exit_only` | `PASS` | Net-new high finding blocked in enforce mode |
| `S05` | Core | `2` | `exit_only` | `PASS` | Unmerged PR policy/baseline tampering rejected |
| `S06` | Core | `2` | `exit_only` | `PASS` | Baseline anti-deletion guard fails closed |
| `S07` | Core | `1` | `exit_only` | `PASS` | Multiplicity pool tracks count=2 legacy + 1 net-new regression |
| `S08` | Core | `0` | `exit_only` | `PASS` | Rename-aware tracking preserves legacy match across git mv |
| `S09` | Core | `0` / `1` | `exit_only` | `PASS` | Legacy-modified escalation: warn=0, enforce=1 |
| `S10` | Core | `0` | `exit_only` | `PASS` | Fork and `dependabot[bot]` PR comment calls safely skipped |
| `S11` | Core | `3` / `0` | `exit_only` | `PASS` | Scanner failure: enforce=exit 3, warn=degraded exit 0 |
| `S12` | Core | `0` | `exit_only` | `PASS` | Two-step rebase & migration-map preserves legacy match |
| `S13` | Core | `0` | `exit_only` | `PASS` | Many-to-one rule consolidation conserves total count (2 -> 2) |
| `S14` | Core | `1` | `exit_only` | `PASS` | Inline suppression diff audit blocks PR |
| `S15` | Core | `0` / `1` | `exit_only` | `PASS` | Waiver lifecycle: active=exit 0 (waived=1), expired=exit 1 |
| `S16` | Core | `0` | `exit_only` | `PASS` | Scope-guarded burn-down (changed vs full) and ratchet tighten (2 -> 1) |
| `S17` | Core | `1` | `exit_only` | `PASS` | Adversarial workflow commands, HTML tags, and mentions neutralized |
| `S18` | Core | `0` | `3eb522f017b6` | `PASS` | Deterministic `decision_hash` & verified monthly evidence `SHA256SUMS` |
| `L01` | Lab S1 | `0` | `c61e54ab07b8` | `PASS` | First-time bootstrap & baseline init with zero ordinal fallbacks |
| `L02` | Lab S2 | `1` | `84349f8d9376` | `PASS` | Net-new finding blocked while legacy debt remains non-blocking |
| `L03` | Lab S3 | `0` | `8f41f89b99a3` | `PASS` | Line-shift & >= 90% file rename invariance passes |
| `L04` | Lab S4 | `0` | `3c394bd9117f` | `PASS` | Target-branch migration-map preserves count conservation |
| `L05` | Lab S5 | `2` | `exit_only` | `PASS` | Anti-tamper & anti-deletion guards fail closed |
| `L06` | Lab S6 | `0` | `d21f1bf7c151` | `PASS` | Policy ladder & active waiver evaluation passes |
| `L07` | Lab S7 | `0` | `602bd10f1e5e` | `PASS` | Deterministic debt burn-down & `ratchet tighten` updates baseline |
| `L08` | Lab S8 | `1` | `bb39a1180272` | `PASS` | Expired waiver stops waiving and blocks fail-closed |
| `L09` | Lab S9 | `3` / `0` | `03cf70e51b20` | `PASS` | Scanner error fails closed in enforce (exit 3) and degrades in warn (exit 0) |
| `L10` | Lab S10 | `0` / `1` | `d2d39ee7cb29` | `PASS (modeled)` | Fork & Dependabot PRs skip comment mutation on read-only tokens |
| `L11` | Lab S11 | `0` / `1` | `440a20a99b97` | `PASS` | Enforcement mode matrix (`shadow`=0, `warn`=0, `enforce`=1) verified |
| `L12` | Lab S12 | `0` | `aef8a8e49406` | `PASS` | Action version bump classified as `legacy-modified` |
| `L13` | Lab S13 | `1` | `84d5a7fa58ef` | `PASS` | PR policy spoofing ignored in favor of `origin/main` authority |
| `L14` | Lab S14 | `1` | `ad4ed8956fec` | `PASS` | Ignore-file suppression diff audit blocks PR |
| `L15` | Lab S15 | `0` | `ac1abefab122` | `PASS` | Scanner rule-ID upgrade via `ratchet migrate` preserves count |
| `L16` | Lab S16 | `0` / `1` | `daa034afb5ba` | `PASS (modeled)` | `merge_group` base SHA evaluation (clean=0, regression=1) |
| `L17` | Lab S17 | `1` | `b70d652532a1` | `PASS` | Adversarial workflow command, HTML, mention & bidi Unicode neutralized |
| `L18` | Lab S18 | `1` | `97ccc52c477c` | `PASS (modeled)` | Direct-push default-branch drift detected under `scope: full` |
| `L19` | Lab S19 | `1` | `294d5e122559` | `PASS` | Multiplicity surplus on existing `PrimaryKey` blocked |

---

## 3. Local WSL2 Engine-Only Benchmark on Recorded SARIF (`proof/benchmark.sh`)

Executed locally in WSL2 via `bash ./proof/benchmark.sh --out /tmp/ratchet-bench.json` (`N=10` measured runs, `1` warm-up run excluded) against `lab/repos/brownfield-platform/` using **pre-recorded SARIF fixtures** (file-copy prep only, no live scanner execution). Because upstream scanners are not invoked in this local harness, `ratchet_check_ms` dominates `total_ms` here; for full end-to-end overhead including live `zizmor`, `trivy`, `gitleaks`, and `checkov` execution on GitHub-hosted runners (`1.07%` / `40.779 ms` median), see [10-Run Hosted-Runner Benchmark](#10-run-hosted-runner-benchmark-ubuntu-latest-run-49929767343) below.

| Component | `min_ms` | `median_ms` | `p95_ms` | `max_ms` |
| --- | ---: | ---: | ---: | ---: |
| Recorded SARIF Fixture Prep (`upstream_scanner_ms`) | `0.252` | `0.289` | `0.393` | `0.393` |
| Ratchet Gate (`ratchet_check_ms`) | `99.642` | `125.834` | `248.820` | `248.820` |
| Total Engine-Only Harness (`total_ms`) | `99.928` | `126.107` | `249.115` | `249.115` |

- **Ratchet share of engine-only recorded-SARIF harness (`ratchet_overhead_median_pct`)**: `99.78%` (engine-only; excludes live scanner runtime)

---

## 4. Static Security & Supply-Chain Gate Receipts

| Check | Command / Source | Outcome |
| --- | --- | --- |
| **Go Formatting** | `gofmt -s -l .` | `PASS` (0 unformatted files) |
| **Static Analysis** | `CGO_ENABLED=0 go vet ./...` | `PASS` (0 warnings) |
| **Module Verification** | `CGO_ENABLED=0 go mod verify` | `PASS` (`all modules verified`) |
| **Race-Enabled Unit & Integration Suite** | `CGO_ENABLED=1 go test -race -count=1 ./...` | `PASS` across all 13 Go packages (`cmd/ratchet`, `internal/baseline`, `internal/buildinfo`, `internal/cloud/aws`, `internal/emit`, `internal/engine`, `internal/evidence`, `internal/gitctx`, `internal/ingest`, `internal/match`, `internal/model`, `internal/policy`, `internal/rules`) |
| **Workflow Security Gate (`zizmor`)** | `zizmor .github/workflows/ action/` (`.github/workflows/ci.yml`) | `PASS` (zero findings under `zizmor==1.5.2`) |
| **Release Integrity & Checksums** | `make release-check` (`Makefile`, `.github/workflows/release.yml`, `SHA256SUMS`) | `PASS` |
| **Repository Governance Diagnostics** | `./bin/ratchet doctor --target main` | `PASS` (`policy`: Schema v2 `default_mode=enforce, scope=changed`; `baseline`: Schema v2 verified; `codeowners`: `.github/CODEOWNERS` covers `.github/ratchet/` and `.ratchet.yml`) |

---

## 5. Live GitHub Actions CI & Proof Execution Evidence

| Workflow | Run ID | Branch / Event | Conclusion | Run URL |
| --- | --- | --- | --- | --- |
| **Ratchet CI** (`.github/workflows/ci.yml`) | `49715266364` | `main` (`push`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49715266364 |
| **Ratchet Self-Gate** (`.github/workflows/ratchet-gate.yml`) | `49714896197` | `feat/phase-49-proof-workflow-and-publisher` (`pull_request`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49714896197 |
| **Ratchet Proof & Benchmark** (`.github/workflows/proof.yml`) | `49714896312` | `feat/phase-49-proof-workflow-and-publisher` (`pull_request`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49714896312 |
| **Ratchet Release** (`.github/workflows/release.yml`) | `49720944011` | `v1.0.0` (`tag` / `ae33e5f`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49720944011 |
| **Ratchet Proof & Benchmark (Keyless OIDC)** (`.github/workflows/proof.yml`) | `49837445133` | `main` (`push` / `3a1f55b`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49837445133 |
| **Ratchet Release (`v1.0.1`)** (`.github/workflows/release.yml`) | `49838386940` | `v1.0.1` (`tag` / `3a1f55b`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49838386940 |
| **Ratchet CI (Cross-OS Matrix)** (`.github/workflows/ci.yml`) | `49844856946` | `phase-3/pin-release-checksum-in-gate` (`pull_request`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49844856946 |
| **Ratchet Hosted Benchmark** (`.github/workflows/benchmark.yml`) | `49929767343` | `phase-4/hosted-benchmarks-and-verified-ledger` (`pull_request`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49929767343 |
| **Ratchet Release (`v1.0.2`)** (`.github/workflows/release.yml`) | `49933188507` | `v1.0.2` (`tag` / `91089d4`) | `success` | https://github.com/Kesab2909/ratchet/actions/runs/49933188507 |

### Live `v1.0.2` Supply-Chain Release Receipt
- **Release Tag**: `v1.0.2` (commit `91089d4ef7cf3e1e28779cbd97764255b2ea632b`)
- **Release URL**: https://github.com/Kesab2909/ratchet/releases/tag/v1.0.2
- **Workflow Run**: https://github.com/Kesab2909/ratchet/actions/runs/49933188507 (`build-and-verify` + `publish-release` with SLSA build provenance attestation)
- **`SHA256SUMS` Manifest SHA-256**: `03cbb283b4ae7e31a0c9e91ece8ba12811b7a7d3c64052dae6ce37857dadc936` (pinned in `.github/workflows/gate.yml` and `action/caller-template.yml`)
- **Verified `SHA256SUMS` Asset**:
```text
217dbd7ae3a46d34b748f483f609b7f2bef314e3fd352bd375495d9a9bb4b121  ratchet_1.0.2_darwin_amd64.tar.gz
35ff37c1d1277d3f65a37c9322e7232c06dbaee07d82abc3235e7f39bc06e67e  ratchet_1.0.2_darwin_arm64.tar.gz
46bcba2c0f83e571871a13ebbdc76df87a82f54a80af7a19a0b553456d803b0f  ratchet_1.0.2_linux_amd64.tar.gz
e57ad3392cb126f7df0ddaf37e68df19354aecde259724acd143e42513cb9d09  ratchet_1.0.2_linux_arm64.tar.gz
1e68efeef9c868d5e7ed891b2c50c56b1da0da6fc12fb35c3de80bacb88c837b  ratchet_1.0.2_windows_amd64.zip
```

### Live `v1.0.1` Supply-Chain Release Receipt
- **Release Tag**: `v1.0.1` (commit `3a1f55ba3db5ec6dcb98e6b6dc50ff7b7afc32d4`)
- **Release URL**: https://github.com/Kesab2909/ratchet/releases/tag/v1.0.1
- **Workflow Run**: https://github.com/Kesab2909/ratchet/actions/runs/49838386940 (`build-and-verify` `3m31s` + `publish-release` `15s` with SLSA build provenance attestation)
- **`SHA256SUMS` Manifest SHA-256**: `be1908c30c75729404b4f5894faf29a404507fa0c4a427b82bc401e7b42b9edf` (pinned in `.github/workflows/gate.yml` and `action/caller-template.yml`)
- **Verified `SHA256SUMS` Asset**:
```text
5ed50708917e2d4b2e23a33866946a026a475542411ec6e0085712a00c257737  ratchet_1.0.1_darwin_amd64.tar.gz
ff185b25436aa4ca94ec2ceda888c4653ee06576b005857cf84ccfd539024f21  ratchet_1.0.1_darwin_arm64.tar.gz
5dbf7c503efdccce9ab72a66e1a3ab9d3d18489ba72c01b05de9fd658a240ad9  ratchet_1.0.1_linux_amd64.tar.gz
87edea0de7192b0f4716458f6035d14a225728a28e9243a827a62697b96c7043  ratchet_1.0.1_linux_arm64.tar.gz
53c8dce9284a5c7828255ada3e903e9b3544a0462f928cb661e10e549afe3269  ratchet_1.0.1_windows_amd64.zip
```

### Cross-OS `decision_hash` Determinism Proof (Run `49844856946`)
- `Cross-OS Determinism (ubuntu-latest)` (`2m52s`): https://github.com/Kesab2909/ratchet/actions/runs/49844856946/job/153600302022
- `Cross-OS Determinism (windows-latest)` (`3m16s`): https://github.com/Kesab2909/ratchet/actions/runs/49844856946/job/153600414235
- `Cross-OS Determinism (macos-latest)` (`3m47s`): https://github.com/Kesab2909/ratchet/actions/runs/49844856946/job/153600296710
- `Verify Cross-OS decision_hash Equality` (`7s`): https://github.com/Kesab2909/ratchet/actions/runs/49844856946/job/153607230730

### 10-Run Hosted-Runner Benchmark (`ubuntu-latest`, Run `49929767343`)
Executed `zizmor@1.5.2`, `trivy@v0.77.0`, `gitleaks@v8.30.1`, and `checkov@3.4.15` alongside `./bin/ratchet check` for 1 warm-up + 10 measured runs against `lab/repos/brownfield-platform/` (`benchmark-hosted.json` artifact):

| Component | Median (ms) | p95 (ms) | Share of Gate |
| --- | ---: | ---: | ---: |
| **Upstream Scanners** (`zizmor`, `trivy`, `gitleaks`, `checkov`) | `3758.801` | `3985.321` | `98.93%` |
| **Ratchet Check** (`./bin/ratchet check`) | `40.779` | `124.737` | `1.07%` |
| **Total End-to-End Gate** | `3801.046` | `4025.634` | `100.00%` |

### `ratchet-lab` Modeled Scenarios & Real Public Repository Baseline Scans
- **`lab/` Modeled Scenarios** (`proof/run_proof.sh`, `37/37` passed in `22s` — **modeled / fixture-simulated events**, not live GitHub webhook deliveries; live GitHub webhook verification requires a separate lab repository with a second account):
  - `L10` *(modeled)* (Fork & Dependabot PRs skip comment mutation on read-only tokens, zero cloud credentials): `exit=0`, `decision_hash=d2d39ee7cb29`.
  - `L16` *(modeled)* (`merge_group` base SHA evaluation: clean=0, regression=1): `exit=1`, `decision_hash=daa034afb5ba`.
  - `L18` *(modeled)* (Direct-push default-branch drift detected under `scope: full`): `exit=1`, `decision_hash=97ccc52c477c`.
- **Read-Only Local Public Repository Smoke Tests** (non-shallow read-only local clones, zero modifications, and **no contact with maintainers**; these are ingestion/normalization **smoke tests**, not proof of gating value against a fresh empty baseline—note that an empty baseline with `entries: []` hashes the canonical empty array `[]`, so any two repos with zero baselined findings share the same `integrity_hash` `4f53cda18c2b...`; only aggregate baselined counts by tool and severity are recorded below with zero specific finding paths, CVEs, or secrets):

| Repository | Ref / Commit | Tools Run | Total | By Tool | Critical | High | Medium | Low | Baseline `integrity_hash` |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| **spf13/cobra** | `main` (`27be41434d81`) | `zizmor@1.5.2`, `trivy@v0.77.0`, `gitleaks@v8.30.1`, `ratchet-rules` | `5` | `zizmor=5`, `trivy=0`, `gitleaks=0`, `ratchet-rules=0` | `0` | `1` | `4` | `0` | `ab842e19d3de...` |
| **BurntSushi/toml** | `master` (`d733fc535e4a`) | `zizmor@1.5.2`, `trivy@v0.77.0`, `gitleaks@v8.30.1`, `ratchet-rules` | `6` | `zizmor=6`, `trivy=0`, `gitleaks=0`, `ratchet-rules=0` | `0` | `0` | `6` | `0` | `ab164287af3c...` |

### Live `v1.0.0` Supply-Chain Release Receipt
- **Release Tag**: `v1.0.0` (commit `ae33e5f61407bd99169b0bd4f289cb7538fa97c0`)
- **Release URL**: https://github.com/Kesab2909/ratchet/releases/tag/v1.0.0
- **Workflow Run**: https://github.com/Kesab2909/ratchet/actions/runs/49720944011 (`build-and-verify` + `publish-release` with SLSA build provenance attestation)
- **Verified `SHA256SUMS` Asset**:
```text
9bb845e4b5f30bccd9ba838311ba3fce2d19e5cd494af314fce673fd87acf0b7  ratchet_1.0.0_darwin_amd64.tar.gz
311f556182d38e483737b6485291bd786c591a84d50436b1287f3ffdc8a939a4  ratchet_1.0.0_darwin_arm64.tar.gz
5a0c8348b1da8e025f831ce294c78da9fc080b3aad2fec8e87a8c84735900576  ratchet_1.0.0_linux_amd64.tar.gz
c6a7846f1b96f00d4e3fbc882f7d30133d97f885dda66cac6dbf231daf3f0ffc  ratchet_1.0.0_linux_arm64.tar.gz
2e33dce36435e456d89fc0d9181c230650d607836ae0c44950e948ca2e44b2b8  ratchet_1.0.0_windows_amd64.zip
```

### Optional Live Cloud Configuration Disclosure
- In `.github/workflows/proof.yml`, `publish-proof-evidence` executes only on `push` to `refs/heads/main` and skips S3 upload with an explicit notice when `vars.RATCHET_EVIDENCE_BUCKET` is unset (and in fork/unconfigured environments). When `RATCHET_EVIDENCE_BUCKET`, `AWS_REGION`, and `AWS_ROLE_ARN` are configured, OIDC federation and `aws s3 cp` fail closed on upload errors.
- Live AWS IAM/S3 client paths in `internal/cloud/aws/` are verified offline via unit tests (`aws_test.go`), and gracefully skip (`cloud_status=skipped`) in `ratchet doctor` / `ratchet check` when no AWS credentials or OIDC token are present.
