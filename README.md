# Ratchet

**Ratchet** is a single-binary (`CGO_ENABLED=0`), CI-agnostic pre-merge security ratchet and integrity-checked evidence gate. It tracks existing `zizmor`, Checkov, Trivy, and Gitleaks debt by structural anchor (`PrimaryKey` + `DetailHash`), blocks only net-new regressions, and adds **~41 ms median overhead (`1.07%` of a ~3.8 s gate)** on GitHub-hosted runners ([`VERIFIED.md`](VERIFIED.md) · [`CASE_STUDY.md`](docs/CASE_STUDY.md)).

```bash
# Quickstart: baseline existing findings on main, then gate PRs locally
ratchet baseline init --input zizmor=zizmor.sarif --target main
ratchet check --local --target main --input zizmor=zizmor.sarif
```

- **Tamper-Evident & Target-Authoritative**: Reads `.ratchet.yml`, `.github/ratchet/baseline.json`, and waivers strictly from `origin/<target>`, with optional keyless AWS OIDC + S3 receipt persistence (`R001-LIVE`).
- **Fail-Closed Debt Burn-Down**: Baseline deletion, unapproved inflation, expired waivers, and unapproved inline suppressions fail closed.

---

## Honesty Guardrails (What Ratchet Is — and Is Not)

1. **Not a Scanner Replacement**: Ratchet wraps, normalizes, and enforces monotonic policy over existing upstream scanners (`zizmor`, Checkov, Trivy, Gitleaks) alongside its targeted built-in rules (`internal/rules/`); it does not replace dedicated SAST, SCA, or secret-scanning engines.
2. **Pre-Merge CI Gate vs. Runtime Containment**: Ratchet blocks net-new static, IaC, and supply-chain regressions at PR time. It does **not** provide runtime kernel, filesystem, or process containment (such as CellBlock); `R004` checks static workflow configuration only.
3. **Bounded Rename & Substitution Heuristics**: Automatic rename tracking uses `git diff --find-renames=90%` (`internal/gitctx/renames.go`), and Pass 2 residual pairing (`internal/match/pass2_3.go`) uses 1-to-1 source-line/column order within the same `PrimaryKey`. Major refactors below `90%` similarity or cross-file splits require an explicit `migration-map.json` (`ratchet rebase` / `ratchet migrate`).
4. **`scope: changed` vs. `scope: full` Cross-File Ripple Trade-Off**: Evaluating only changed files (`scope: changed`) prevents noisy false-positive blocking on untouched files, but edits to shared modules or variables can introduce findings in untouched callers. Running `ratchet drift` / `ratchet check --scope full` reconciles default-branch drift asynchronously on `main`.
5. **Technical Evidence, Not Compliance Certification**: `ratchet evidence` (`SOC2ControlAttestation` in `internal/evidence/collector.go`) generates deterministic, auditor-reviewable technical evidence bundles (`decision_hash`, `SHA256SUMS`) as a mapping for auditor review; it does **not** constitute SOC 2 or regulatory compliance certification, and control IDs (`CC6.1`, `CC7.1`, `CC7.2`, `CC8.1`) must be verified with a qualified auditor prior to client compliance use.

---

## Architecture & Execution Pipeline

```text
  [Upstream Scanners: zizmor / Checkov / Trivy / Gitleaks]
                      │  (bounded JSON/SARIF, path-sanitized)
                      ▼
  1. Hostile-Input SARIF/YAML Ingestion    (internal/ingest/)
                      │
                      ▼
  2. Structural Anchor Extraction          (internal/model/, internal/rules/)
                      │
                      ▼
  3. Zero-Checkout origin/<target> Context (internal/gitctx/)
     + 90% Rename Remapping                (reads .ratchet.yml & baseline.json from target)
                      │
                      ▼
  4. Pass 1–3 Multiplicity Matching Engine (internal/match/)
     (Pass 1 Exact -> Pass 2 Legacy-Modified -> Pass 3 Surplus/Deficit)
                      │
                      ▼
  5. Integrity & Decision Hashing          (internal/baseline/store.go, internal/engine/hash.go)
     (integrity_hash + deterministic decision_hash)
                      │
                      ▼
  6. Sanitized PR Comment / SARIF          (internal/emit/)
     + Optional AWS OIDC & S3 Receipt Sink (internal/cloud/aws/)
```

Deep-dive documentation:
- [Architecture & Non-Circular Release Design](docs/DESIGN.md)
- [Threat Model & Honesty Guardrails](docs/THREAT_MODEL.md)
- [Deployment, CODEOWNERS & Rulesets Runbook](docs/DEPLOYMENT.md)
- [1-Page Architecture & Benchmark Case Study](docs/CASE_STUDY.md)
- [Auditable Verification Ledger](VERIFIED.md) (`v1.0.2` SLSA release, 3-OS `decision_hash` equality, keyless OIDC S3 evidence proof, and `40.779 ms` / `1.07%` median hosted-runner overhead)

---

## 60-Second Quickstart

```bash
# 1. Initialize baseline.json (Schema v2) and starter .ratchet.yml (shadow mode)
ratchet baseline init \
  --input zizmor=zizmor.sarif \
  --input trivy-json=trivy.json \
  --write-policy

# 2. Run local pre-push gate against origin/main (or install .git/hooks/pre-push)
ratchet check --local --target main
make install-hooks
```

To enforce in GitHub Actions without path-filter hangs on `pull_request` and `merge_group`, copy `action/caller-template.yml` or call `.github/workflows/gate.yml` via `workflow_call` pinned to a 40-character commit SHA.

---

## CLI Reference & Exit Codes

| Command | Purpose |
| --- | --- |
| `ratchet baseline init` | Initialize `.github/ratchet/baseline.json` (Schema v2) and starter `.ratchet.yml` |
| `ratchet check --local --target main` | Evaluate local or CI changes against target-branch policy, baseline, and waivers |
| `ratchet tighten` | Monotonically burn down `baseline.json` as baselined findings are fixed |
| `ratchet rebase` | Generate `migration-map.json` for manual `PrimaryKey` renames (`--map old=new`) |
| `ratchet drift` | Reconcile default-branch drift asynchronously under `scope: full` |
| `ratchet rollout` | Onboard repositories progressively across `shadow` -> `warn` -> `enforce` |
| `ratchet evidence` | Collect monthly technical evidence bundle (`evidence-YYYY-MM.json`, `.md`, `SHA256SUMS`) |
| `ratchet doctor` | Run pre-flight Git, governance, `CODEOWNERS`, and scanner `PATH` diagnostics |

### Exit Codes (`0`–`5`)

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `pass` | Clean PR, `shadow`/`warn` mode, or degraded non-enforce scanner |
| `1` | `regressions` | Blocking net-new findings, escalated legacy-modified findings, expired waivers, or blocked inline suppressions |
| `2` | `integrity_fail` | Tampered/malformed baseline or waivers, `B_PR` subset violation, or deleted baseline (`RATCHET_INITIALIZED=true`) |
| `3` | `scanner_error` | Missing, crashed, oversized, or corrupt scanner output in `enforce` mode |
| `4` | `config_error` | Invalid `.ratchet.yml`, malformed CLI flags, or invalid pre-push hook stdin |
| `5` | `internal_error` | Unexpected internal/IO error |

---

## Honest Comparison Matrix

| Capability | Ratchet | Raw SARIF Upload (Code Scanning) | Naive Baseline Diff Scripts | Enterprise ASPM Platforms |
| --- | --- | --- | --- | --- |
| **Line-number & rename invariance** | Structural `PrimaryKey` + `DetailHash` + `--find-renames=90%` | Partial fingerprint heuristics | Breaks on line shifts & `git mv` | Varies by vendor |
| **Monotonic anti-tamper baselines** | Schema v2 `integrity_hash` + `B_PR <= B_merge_base` | No | Usually plain JSON diff | Managed server-side |
| **Target-branch policy authority** | Reads `origin/<target>` via `git show` | Reads workflow/default branch | Often reads untrusted PR tree | SaaS control plane |
| **Fork & Dependabot PR safety** | Least-privilege job isolation + bot/fork skip | Read-only check, no PR comment | Frequently fails on read-only tokens | Requires external token setup |
| **Deployment footprint** | Single `CGO_ENABLED=0` binary (zero runtime deps) | GitHub-hosted only | Custom scripts per repo | SaaS / DB infrastructure |

---

## Open-Source Core & Commercial Tiers

| Tier | Scope & Capabilities |
| --- | --- |
| **Open-Source Core (`Apache-2.0`, [LICENSE](LICENSE))** | Full single-binary CLI (`check`, `baseline`, `tighten`, `rebase`, `migrate`, `evidence`, `explain`, `doctor`), composite action (`action/action.yml`), reusable workflow (`.github/workflows/gate.yml`), caller template (`action/caller-template.yml`), and AWS OIDC/S3 integration (`deploy/aws-terraform/`). |
| **Commercial Pilot / Fleet Onboarding** | Guided multi-repo rollout (`shadow` -> `warn` -> `enforce`), custom rule-pack authoring, `CODEOWNERS`/Rulesets hardening, and migration-map engineering for legacy repositories. |
| **Managed Audit-Evidence Package** | Automated S3 evidence sink provisioning, monthly `decision_hash` / `SHA256SUMS` evidence packaging workflows, and technical control-mapping walkthroughs for external auditors. |

---

## Governance & Pinning Model

- **Solo Ownership vs. Team Governance**: This repository is solo-maintained, so `enforce_admins: false` and a single CODEOWNER (`@Kesab2909` in `.github/CODEOWNERS`) are deliberate. For team or production deployments, enable `enforce_admins: true` and require multi-reviewer CODEOWNERS approval.
- **Self-Gate Dogfooding vs. Client SHA Pinning**: `.github/workflows/ratchet-gate.yml` intentionally builds and runs `./bin/ratchet` from the PR's own code to dogfood Ratchet on itself. Client repositories consuming Ratchet **must** pin `Kesab2909/ratchet/.github/workflows/gate.yml@<commit-sha>` and `Kesab2909/ratchet/action@<commit-sha>` by full 40-character commit SHA.
