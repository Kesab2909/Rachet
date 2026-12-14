# Threat Model & Architectural Invariants

Ratchet assumes PR branches are **untrusted** until reviewed and merged. Every governance artifact, scanner payload, and output channel is validated fail-closed.

## Threat Matrix (T1–T10)

| ID | Bypass / Attack Vector | Enforcement Mechanism & Code Path | Proof Stage |
| --- | --- | --- | --- |
| **T1** | **Baseline tampering / inflation in PR** | `baseline.ParseAndVerifyBaseline` checks Schema v2, canonical sort, and `integrity_hash`; `baseline.VerifyMonotonicSubset` enforces `B_PR <= B_merge_base` in `engine.Evaluate` | `S05` |
| **T2** | **Policy downgrade in PR `.ratchet.yml`** | `check_cmd.go` reads `.ratchet.yml` exclusively from `gitCtx.TargetRef` via `repo.ReadFileAtRef` | `S05` |
| **T3** | **Baseline deletion / reset to bootstrap** | `repo.CheckBaselineLifecycle` + `check_cmd.go` `!headExists` check fail closed with `ExitIntegrityFail` (`2`) | `S06` |
| **T4** | **Scanner crash / timeout in `enforce` mode** | `engine.Evaluate` Invariant 4 fails closed with `ExitScannerError` (`3`) on missing/failed `enforce` tools; `warn`/`shadow` degrade without resolving debt | `S11` |
| **T5** | **Inline suppression / `.trivyignore` smuggling** | `policy.AuditRepoSuppressions` scans unified `git diff -U0` between `TargetCommitSHA` and `HeadCommitSHA` | `S14` |
| **T6** | **Stale or unbounded-lifetime waivers** | `policy.ParseWaivers` enforces `<= 90` day lifetime; `policy.ApplyWaivers` stops waiving past `expires_on` and records `expired_waiver_hits` | `S15` |
| **T7** | **Fork / dependency-bot PR token leakage** | `emit.ShouldSkipPRComment` skips comment API calls on `IsFork`, `dependabot[bot]`, `renovate[bot]`, or missing token | `S10` |
| **T8** | **Workflow-command / Markdown XSS injection** | `emit.FormatAnnotationLine` escapes `%`, `\r`, `\n`, `::`; `emit.SanitizeMarkdownText` neutralizes HTML tags and `@mentions` | `S17` |
| **T9** | **Path traversal & symlink escape** | `ingest.SanitizeArtifactPath` and `resolveSafePathInRoot` reject `..`, absolute paths, drive letters, URL-encoded traversals, and escaping symlinks | `S02` / unit tests |
| **T10** | **Partial-scope burn-down inflation** | `engine.Evaluate` only computes `resolved_debt` under `scope: full` with `HeadFiles` verification and `ScannerOK` | `S16` |
