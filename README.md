# Ratchet

**Ratchet** is a single-binary, CI-agnostic pre-merge security gate written in Go (`CGO_ENABLED=0`, zero runtime dependencies). It enforces monotonic security debt burn-down: existing baselined findings are tracked without blocking, while net-new regressions, unapproved baseline inflation, and newly introduced inline suppressions fail closed.

---

## The 9 Architectural Invariants

1. **Target-Branch Authority**: `.ratchet.yml`, `.github/ratchet/baseline.json`, `.github/ratchet/waivers.yml`, and `.github/ratchet/migration-map.json` are read exclusively from the target branch (`origin/<target>` or `merge_group` base SHA)—never from the PR working tree.
2. **Monotonic Subset Enforcement**: If a PR modifies `baseline.json`, `B_PR` must be a strict monotonic subset of `B_merge_base` (`count_PR <= count_base`), allowing only verified `legacy-modified` `detail_hash` updates.
3. **Expiration-Enforced Waivers**: Waivers require owner, ticket, reason, and `expires_on` (max 90-day lifetime). Expired waivers stop waiving and block on hit.
4. **Mode-Aware Fail-Closed Scanner Integrity**: Missing or crashed scanners in `enforce` mode fail closed with exit code `3`; `shadow`/`warn` modes degrade to `ScannerDegraded` without resolving debt.
5. **Rename-Aware Git Tracking**: `git diff --find-renames=90%` remaps moved files to prevent false regressions on `git mv`.
6. **Scope-Guarded Burn-Down**: `scope: changed` never marks un-scanned files as resolved; `scope: full` partitions resolved debt into `fixed`, `removed`, and `excluded`.
7. **Inline Suppression & Ignore-File Audit**: Unified diff inspection detects newly added `# zizmor: ignore`, `# checkov: skip`, `# trivy: ignore`, `gitleaks: allow`, and `.trivyignore`/`.gitleaksignore` entries.
8. **Deterministic `decision_hash`**: Canonical JSON hashing excludes wall-clock timestamps and CI run URLs so identical inputs always yield the exact same `decision_hash`.
9. **Bootstrap & Anti-Deletion Protection**: Repositories with no baseline history run safely in bootstrap `shadow` mode; deleting an existing `baseline.json` (or setting `RATCHET_INITIALIZED=true` without a baseline) fails closed with exit code `2`.

---

## 5-Minute Quickstart

1. **Initialize baseline and starter policy** (`default_mode: shadow`):
   ```bash
   ratchet baseline init \
     --input zizmor=zizmor.sarif \
     --input trivy-json=trivy.json \
     --write-policy
   ```
2. **Add the GitHub Actions Composite Action** (see `templates/github-workflow-pr.yml` or `action/action.yml`):
   ```yaml
   - uses: Kesab2909/ratchet/action@v1.0.0
     with:
       target: ${{ github.base_ref || 'main' }}
       inputs: |
         zizmor=zizmor.sarif
         trivy-json=trivy.json
   ```
3. **Schedule gradual rollout** in `.ratchet.yml` using `warn_from` and `enforce_from` UTC dates (`shadow` -> `warn` -> `enforce`).

---

## CLI Reference

| Subcommand | Purpose |
| --- | --- |
| `ratchet check` | Evaluate PR changes against target-branch policy, baseline, waivers, and suppressions |
| `ratchet baseline init` | Initialize `.github/ratchet/baseline.json` (Schema v2) from scanner outputs |
| `ratchet tighten` | Monotonically burn down `baseline.json` for scanned tools as findings are fixed |
| `ratchet rebase` | Generate signed `migration-map.json` for manual `PrimaryKey` renames (`--map old=new`) |
| `ratchet migrate` | Auto-generate `migration-map.json` across scanner rule upgrades (`--to tool=path`) |
| `ratchet evidence` | Collect tamper-evident monthly SOC 2 governance bundle (`evidence-YYYY-MM.json`, `.md`, `SHA256SUMS`) |
| `ratchet explain` | Explain `receipt.json` classifications (`new`, `legacy-modified`, `legacy`, `waived`) and remediation |
| `ratchet doctor` | Run pre-flight Git, governance artifact, `CODEOWNERS`, and scanner `PATH` diagnostics |
| `ratchet version` | Print build version, commit, build date, Go version, and platform (`--json`) |

### Canonical Exit Codes

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `pass` | Clean PR, `shadow`/`warn` mode, or degraded non-enforce scanner |
| `1` | `regressions` | Blocking net-new findings, expired waiver hits, or blocked inline suppressions |
| `2` | `integrity_fail` | Tampered/malformed `baseline.json`, `waivers.yml`, `migration-map.json`, subset violation, or deleted baseline |
| `3` | `scanner_error` | Missing, crashed, or corrupt scanner output for an `enforce`-mode tool |
| `4` | `config_error` | Invalid `.ratchet.yml` or malformed CLI flags |
| `5` | `internal_error` | Unexpected internal/IO error |

---

## Security Model Highlights

- **Bounded Ingestion**: Hard ceilings on SARIF/JSON payloads (`64 MiB`), YAML files (`1 MiB`), result counts (`100,000`), and string lengths (`4,096` bytes).
- **Path Traversal & Symlink Guards**: Rejects `..`, absolute paths, Windows drive prefixes, URL-encoded traversals, and symlinks escaping the repository root.
- **Output Sanitization**: Escapes `%0A`/`%0D`/`::` in GitHub workflow annotations and neutralizes HTML tags and `@mentions` in Markdown PR comments and step summaries.
- **Fork & Bot Safety**: Skips GitHub PR comment API calls on fork PRs and `dependabot[bot]` / `renovate[bot]` contexts.
