package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "PASS", "WARN", "FAIL", "INFO"
	Message string `json:"message"`
}

type doctorSummary struct {
	ExitCode  model.ExitCode `json:"exit_code"`
	TargetRef string         `json:"target_ref,omitempty"`
	Checks    []doctorCheck  `json:"checks"`
}

// runDoctor executes `ratchet doctor [flags]`.
func runDoctor(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		targetFlag           string
		localFlag            bool
		policyPathFlag       string
		baselinePathFlag     string
		waiversPathFlag      string
		migrationMapPathFlag string
		jsonFlag             bool
	)

	fs.StringVar(&targetFlag, "target", "main", "target branch")
	fs.BoolVar(&localFlag, "local", false, "check local target branch instead of origin/<target>")
	fs.StringVar(&policyPathFlag, "policy-path", policy.DefaultPolicyPath, "policy file path")
	fs.StringVar(&baselinePathFlag, "baseline-path", gitctx.DefaultBaselinePath, "baseline file path")
	fs.StringVar(&waiversPathFlag, "waivers-path", policy.DefaultWaiversPath, "waivers file path")
	fs.StringVar(&migrationMapPathFlag, "migration-map-path", baseline.DefaultMigrationMapPath, "migration map file path")
	fs.BoolVar(&jsonFlag, "json", false, "output structured JSON diagnostics")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printDoctorUsage(stdout)
			return model.ExitPass
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for doctor\n", fs.Arg(0))
		return model.ExitConfigError
	}
	if err := gitctx.ValidateGitRef(targetFlag); err != nil {
		fmt.Fprintf(stderr, "error: invalid --target %q: %v\n", targetFlag, err)
		return model.ExitConfigError
	}

	ctx := context.Background()
	var checks []doctorCheck
	exitCode := model.ExitPass
	recordFailure := func(code model.ExitCode) {
		exitCode = model.CombineExitCodes(exitCode, code)
	}

	// 1. Git binary & repository checks.
	if gitVer, err := runCmdFirstLine(ctx, ".", "git", "--version"); err != nil {
		checks = append(checks, doctorCheck{Name: "git_version", Status: "FAIL", Message: fmt.Sprintf("git unavailable: %v", err)})
		recordFailure(model.ExitConfigError)
	} else {
		checks = append(checks, doctorCheck{Name: "git_version", Status: "PASS", Message: gitVer})
	}

	repo, err := gitctx.OpenRepo(".")
	if err != nil {
		checks = append(checks, doctorCheck{Name: "git_repo", Status: "FAIL", Message: fmt.Sprintf("not a Git repository: %v", err)})
		recordFailure(model.ExitConfigError)
		return emitDoctorResult(stdout, stderr, jsonFlag, doctorSummary{ExitCode: exitCode, Checks: checks})
	}
	checks = append(checks, doctorCheck{Name: "git_repo", Status: "PASS", Message: repo.Root()})

	if shallowOut, err := runCmdFirstLine(ctx, repo.Root(), "git", "rev-parse", "--is-shallow-repository"); err == nil {
		if shallowOut == "true" {
			checks = append(checks, doctorCheck{Name: "git_shallow", Status: "WARN", Message: "shallow clone detected; full history recommended for baseline lifecycle verification"})
		} else {
			checks = append(checks, doctorCheck{Name: "git_shallow", Status: "PASS", Message: "full history available"})
		}
	}

	targetRef, targetWarn := resolveDoctorTargetRef(ctx, repo.Root(), targetFlag, localFlag)
	if targetRef == "" {
		checks = append(checks, doctorCheck{Name: "target_ref", Status: "FAIL", Message: fmt.Sprintf("target branch %q not found", targetFlag)})
		recordFailure(model.ExitConfigError)
		return emitDoctorResult(stdout, stderr, jsonFlag, doctorSummary{ExitCode: exitCode, Checks: checks})
	}
	if targetWarn != "" {
		checks = append(checks, doctorCheck{Name: "target_ref", Status: "WARN", Message: targetWarn})
	} else {
		checks = append(checks, doctorCheck{Name: "target_ref", Status: "PASS", Message: targetRef})
	}

	// 2. Target-branch governance artifacts.
	maxBytes := ingest.DefaultMaxSARIFBytes
	if rawPol, found, err := repo.ReadFileAtRef(ctx, targetRef, policyPathFlag, ingest.MaxYAMLBytes); err != nil {
		checks = append(checks, doctorCheck{Name: "policy", Status: "FAIL", Message: fmt.Sprintf("failed to read %s: %v", policyPathFlag, err)})
		recordFailure(model.ExitConfigError)
	} else if !found {
		checks = append(checks, doctorCheck{Name: "policy", Status: "INFO", Message: fmt.Sprintf("%s not present on %s (using defaults)", policyPathFlag, targetRef)})
	} else if pol, err := policy.ParsePolicy(rawPol); err != nil {
		checks = append(checks, doctorCheck{Name: "policy", Status: "FAIL", Message: fmt.Sprintf("invalid %s: %v", policyPathFlag, err)})
		recordFailure(model.ExitConfigError)
	} else {
		if lim, limErr := pol.ResolvedLimits(); limErr == nil {
			maxBytes = lim.MaxSARIFBytes
		}
		checks = append(checks, doctorCheck{Name: "policy", Status: "PASS", Message: fmt.Sprintf("valid Schema v%d (default_mode=%s, scope=%s)", pol.Version, pol.DefaultMode, pol.Scope)})
	}

	if rawBase, found, err := repo.ReadFileAtRef(ctx, targetRef, baselinePathFlag, maxBytes); err != nil {
		checks = append(checks, doctorCheck{Name: "baseline", Status: "FAIL", Message: fmt.Sprintf("failed to read %s: %v", baselinePathFlag, err)})
		recordFailure(model.ExitIntegrityFail)
	} else if !found {
		checks = append(checks, doctorCheck{Name: "baseline", Status: "INFO", Message: fmt.Sprintf("%s not present on %s (bootstrap mode)", baselinePathFlag, targetRef)})
	} else if bf, err := baseline.ParseAndVerifyBaseline(rawBase, maxBytes); err != nil {
		checks = append(checks, doctorCheck{Name: "baseline", Status: "FAIL", Message: fmt.Sprintf("integrity verification failed: %v", err)})
		recordFailure(model.ExitIntegrityFail)
	} else {
		checks = append(checks, doctorCheck{Name: "baseline", Status: "PASS", Message: fmt.Sprintf("Schema v%s verified (%d entries, hash=%s)", bf.SchemaVersion, bf.EntryCount, bf.IntegrityHash[:12])})
	}

	nowUTC := time.Now().UTC()
	if rawWaiv, found, err := repo.ReadFileAtRef(ctx, targetRef, waiversPathFlag, ingest.MaxYAMLBytes); err != nil {
		checks = append(checks, doctorCheck{Name: "waivers", Status: "FAIL", Message: fmt.Sprintf("failed to read %s: %v", waiversPathFlag, err)})
		recordFailure(model.ExitIntegrityFail)
	} else if !found {
		checks = append(checks, doctorCheck{Name: "waivers", Status: "INFO", Message: fmt.Sprintf("%s not present on %s", waiversPathFlag, targetRef)})
	} else if wf, err := policy.ParseWaivers(rawWaiv, nowUTC); err != nil {
		checks = append(checks, doctorCheck{Name: "waivers", Status: "FAIL", Message: fmt.Sprintf("validation failed: %v", err)})
		recordFailure(model.ExitIntegrityFail)
	} else {
		weval, _ := policy.ApplyWaivers(nil, wf, nowUTC)
		if len(weval.Expired) > 0 || len(weval.ExpiringSoon) > 0 {
			checks = append(checks, doctorCheck{
				Name:    "waivers",
				Status:  "WARN",
				Message: fmt.Sprintf("%d total (%d active, %d expired, %d expiring soon)", len(wf.Waivers), weval.ActiveCount, len(weval.Expired), len(weval.ExpiringSoon)),
			})
		} else {
			checks = append(checks, doctorCheck{
				Name:    "waivers",
				Status:  "PASS",
				Message: fmt.Sprintf("%d total (%d active)", len(wf.Waivers), weval.ActiveCount),
			})
		}
	}

	if rawMig, found, err := repo.ReadFileAtRef(ctx, targetRef, migrationMapPathFlag, ingest.MaxYAMLBytes); err != nil {
		checks = append(checks, doctorCheck{Name: "migration_map", Status: "FAIL", Message: fmt.Sprintf("failed to read %s: %v", migrationMapPathFlag, err)})
		recordFailure(model.ExitIntegrityFail)
	} else if !found {
		checks = append(checks, doctorCheck{Name: "migration_map", Status: "INFO", Message: fmt.Sprintf("%s not present on %s", migrationMapPathFlag, targetRef)})
	} else if mm, err := baseline.ParseAndVerifyMigrationMap(rawMig, ingest.MaxYAMLBytes); err != nil {
		checks = append(checks, doctorCheck{Name: "migration_map", Status: "FAIL", Message: fmt.Sprintf("integrity verification failed: %v", err)})
		recordFailure(model.ExitIntegrityFail)
	} else {
		checks = append(checks, doctorCheck{Name: "migration_map", Status: "PASS", Message: fmt.Sprintf("Schema v%s verified (%d mappings)", mm.SchemaVersion, mm.MappingCount)})
	}

	// 3. CODEOWNERS protection check.
	checks = append(checks, checkCodeownersProtection(ctx, repo, targetRef))

	// 4. Optional scanner binary discovery on PATH.
	for _, tool := range []string{"zizmor", "checkov", "trivy", "gitleaks"} {
		checks = append(checks, discoverScannerBinary(ctx, tool))
	}

	return emitDoctorResult(stdout, stderr, jsonFlag, doctorSummary{
		ExitCode:  exitCode,
		TargetRef: targetRef,
		Checks:    checks,
	})
}

func resolveDoctorTargetRef(ctx context.Context, repoRoot, targetBranch string, localOnly bool) (string, string) {
	if !localOnly {
		remoteRef := "origin/" + targetBranch
		if _, err := runCmdFirstLine(ctx, repoRoot, "git", "rev-parse", "--verify", remoteRef+"^{commit}"); err == nil {
			return remoteRef, ""
		}
	}
	if _, err := runCmdFirstLine(ctx, repoRoot, "git", "rev-parse", "--verify", targetBranch+"^{commit}"); err == nil {
		if !localOnly {
			return targetBranch, fmt.Sprintf("using local %s (origin/%s not found)", targetBranch, targetBranch)
		}
		return targetBranch, ""
	}
	return "", ""
}

func checkCodeownersProtection(ctx context.Context, repo *gitctx.Repo, targetRef string) doctorCheck {
	raw, found, err := repo.ReadFileAtRef(ctx, targetRef, ".github/CODEOWNERS", ingest.MaxYAMLBytes)
	if err != nil {
		return doctorCheck{Name: "codeowners", Status: "WARN", Message: fmt.Sprintf("failed to inspect .github/CODEOWNERS: %v", err)}
	}
	if !found {
		return doctorCheck{Name: "codeowners", Status: "WARN", Message: ".github/CODEOWNERS not found; protect .github/ratchet/ and .ratchet.yml"}
	}

	var hasRatchetDir, hasPolicyFile bool
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		pat := fields[0]
		if strings.Contains(pat, ".github/ratchet") {
			hasRatchetDir = true
		}
		if strings.Contains(pat, ".ratchet.yml") {
			hasPolicyFile = true
		}
	}

	if hasRatchetDir && hasPolicyFile {
		return doctorCheck{Name: "codeowners", Status: "PASS", Message: ".github/CODEOWNERS covers .github/ratchet/ and .ratchet.yml"}
	}
	return doctorCheck{Name: "codeowners", Status: "WARN", Message: ".github/CODEOWNERS lacks explicit rules for both .github/ratchet/ and .ratchet.yml"}
}

func discoverScannerBinary(ctx context.Context, tool string) doctorCheck {
	path, err := exec.LookPath(tool)
	if err != nil {
		return doctorCheck{Name: "scanner_" + tool, Status: "INFO", Message: "not on PATH"}
	}
	ver, err := runCmdFirstLine(ctx, ".", path, "--version")
	if err != nil || ver == "" {
		return doctorCheck{Name: "scanner_" + tool, Status: "PASS", Message: fmt.Sprintf("found at %s", path)}
	}
	return doctorCheck{Name: "scanner_" + tool, Status: "PASS", Message: ver}
}

func runCmdFirstLine(ctx context.Context, dir, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(string(out)), "\r\n", "\n"), "\n")
	return strings.TrimSpace(line), nil
}

func emitDoctorResult(stdout, stderr io.Writer, jsonMode bool, summary doctorSummary) model.ExitCode {
	if jsonMode {
		raw, err := encodeJSONPretty(summary)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to encode JSON diagnostics: %v\n", err)
			return model.ExitInternalError
		}
		fmt.Fprint(stdout, string(raw))
		return summary.ExitCode
	}

	for _, chk := range summary.Checks {
		fmt.Fprintf(stdout, "[%s] %-16s %s\n", chk.Status, chk.Name, chk.Message)
	}
	return summary.ExitCode
}

func printDoctorUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet doctor [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --target <branch>             Target branch (default \"main\")")
	fmt.Fprintln(w, "  --local                       Check local target branch instead of origin/<target>")
	fmt.Fprintln(w, "  --policy-path <path>          Policy path (default \".ratchet.yml\")")
	fmt.Fprintln(w, "  --baseline-path <path>        Baseline path (default \".github/ratchet/baseline.json\")")
	fmt.Fprintln(w, "  --waivers-path <path>         Waivers path (default \".github/ratchet/waivers.yml\")")
	fmt.Fprintln(w, "  --migration-map-path <path>   Migration map path (default \".github/ratchet/migration-map.json\")")
	fmt.Fprintln(w, "  --json                        Emit structured JSON diagnostics")
}
