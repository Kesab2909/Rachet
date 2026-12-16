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
| `L10` | Lab S10 | `0` / `1` | `d2d39ee7cb29` | `PASS` | Fork & Dependabot PRs skip comment mutation on read-only tokens |
| `L11` | Lab S11 | `0` / `1` | `440a20a99b97` | `PASS` | Enforcement mode matrix (`shadow`=0, `warn`=0, `enforce`=1) verified |
| `L12` | Lab S12 | `0` | `aef8a8e49406` | `PASS` | Action version bump classified as `legacy-modified` |
| `L13` | Lab S13 | `1` | `84d5a7fa58ef` | `PASS` | PR policy spoofing ignored in favor of `origin/main` authority |
| `L14` | Lab S14 | `1` | `ad4ed8956fec` | `PASS` | Ignore-file suppression diff audit blocks PR |
| `L15` | Lab S15 | `0` | `ac1abefab122` | `PASS` | Scanner rule-ID upgrade via `ratchet migrate` preserves count |
| `L16` | Lab S16 | `0` / `1` | `daa034afb5ba` | `PASS` | `merge_group` base SHA evaluation (clean=0, regression=1) |
| `L17` | Lab S17 | `1` | `b70d652532a1` | `PASS` | Adversarial workflow command, HTML, mention & bidi Unicode neutralized |
| `L18` | Lab S18 | `1` | `97ccc52c477c` | `PASS` | Direct-push default-branch drift detected under `scope: full` |
| `L19` | Lab S19 | `1` | `294d5e122559` | `PASS` | Multiplicity surplus on existing `PrimaryKey` blocked |

---

## 3. 10-Run Runner Latency Benchmark Receipts (`proof/benchmark.sh`)

Executed via `bash ./proof/benchmark.sh --out /tmp/ratchet-bench.json` (`N=10` measured runs, `1` warm-up run excluded) against `lab/repos/brownfield-platform/`:

| Component | `min_ms` | `median_ms` | `p95_ms` | `max_ms` |
| --- | ---: | ---: | ---: | ---: |
| Upstream Scanner Prep (`upstream_scanner_ms`) | `0.252` | `0.289` | `0.393` | `0.393` |
| Ratchet Gate (`ratchet_check_ms`) | `99.642` | `125.834` | `248.820` | `248.820` |
| Total End-to-End (`total_ms`) | `99.928` | `126.107` | `249.115` | `249.115` |

- **Ratchet median share of total gate runtime (`ratchet_overhead_median_pct`)**: `99.78%`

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
