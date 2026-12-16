package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestFinalRepositoryCompletenessAndZeroDebtAudit(t *testing.T) {
	root := findRepoRoot(t)

	requiredDeliverables := []struct {
		name string
		path string
	}{
		{name: "README", path: "README.md"},
		{name: "VERIFIED ledger", path: "VERIFIED.md"},
		{name: "LICENSE", path: "LICENSE"},
		{name: "Makefile", path: "Makefile"},
		{name: "composite action", path: "action/action.yml"},
		{name: "caller workflow template", path: "action/caller-template.yml"},
		{name: "CI workflow", path: ".github/workflows/ci.yml"},
		{name: "reusable gate workflow", path: ".github/workflows/gate.yml"},
		{name: "proof workflow", path: ".github/workflows/proof.yml"},
		{name: "self-gate workflow", path: ".github/workflows/ratchet-gate.yml"},
		{name: "release workflow", path: ".github/workflows/release.yml"},
		{name: "design doc", path: "docs/DESIGN.md"},
		{name: "threat model doc", path: "docs/THREAT_MODEL.md"},
		{name: "deployment runbook", path: "docs/DEPLOYMENT.md"},
		{name: "proof harness", path: "proof/run_proof.sh"},
		{name: "benchmark script", path: "proof/benchmark.sh"},
		{name: "pre-push hook", path: "scripts/pre-push-hook.sh"},
		{name: "lab repos manifest", path: "lab/repos/manifest.json"},
		{name: "lab fixtures manifest", path: "lab/fixtures/manifest.json"},
	}

	t.Run("RequiredDeliverablesExist", func(t *testing.T) {
		for _, tc := range requiredDeliverables {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				fullPath := filepath.Join(root, filepath.FromSlash(tc.path))
				info, err := os.Stat(fullPath)
				if err != nil {
					t.Fatalf("required deliverable %s missing: %v", tc.path, err)
				}
				if info.IsDir() || info.Size() == 0 {
					t.Fatalf("required deliverable %s must be a non-empty file (isDir=%v, size=%d)", tc.path, info.IsDir(), info.Size())
				}
			})
		}
	})

	trackedFiles := listTrackedFiles(t, root)

	t.Run("ZeroDebtMarkersAcrossTrackedSources", func(t *testing.T) {
		debtPattern := regexp.MustCompile(`\b(TODO|FIXME|XXX|HACK)\b`)
		sourceExts := map[string]bool{
			".go":   true,
			".yml":  true,
			".yaml": true,
			".sh":   true,
			".md":   true,
		}

		for _, rel := range trackedFiles {
			ext := strings.ToLower(filepath.Ext(rel))
			if !sourceExts[ext] {
				continue
			}
			// Exclude explicit negative/assertion test files that reference marker regexes or hostile test inputs.
			if strings.HasSuffix(rel, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("read tracked file %s: %v", rel, err)
			}
			for lineNo, line := range strings.Split(string(raw), "\n") {
				if match := debtPattern.FindString(line); match != "" {
					t.Fatalf("forbidden debt marker %q found in %s:%d: %s", match, rel, lineNo+1, strings.TrimSpace(line))
				}
			}
		}
	})

	t.Run("ZeroTrackedBuildOrSecretArtifacts", func(t *testing.T) {
		for _, rel := range trackedFiles {
			lower := strings.ToLower(rel)
			if strings.HasPrefix(lower, "bin/") || strings.HasPrefix(lower, "dist/") {
				t.Fatalf("compiled binary/artifact directory must not be tracked: %s", rel)
			}
			if strings.HasSuffix(lower, ".out") || strings.HasSuffix(lower, ".cov") || strings.Contains(filepath.Base(lower), "coverage") {
				t.Fatalf("coverage/temp artifact must not be tracked: %s", rel)
			}
			isSecretExt := strings.HasSuffix(lower, ".env") || strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key")
			if isSecretExt && !strings.HasPrefix(lower, "lab/repos/") {
				t.Fatalf("secret/credential file outside seeded lab fixtures must not be tracked: %s", rel)
			}
		}
	})

	t.Run("LFLineEndingsAcrossCodeAndScripts", func(t *testing.T) {
		for _, rel := range trackedFiles {
			ext := strings.ToLower(filepath.Ext(rel))
			base := filepath.Base(rel)
			if ext != ".sh" && ext != ".go" && base != "Makefile" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("read tracked file %s: %v", rel, err)
			}
			if bytes.Contains(raw, []byte("\r\n")) {
				t.Fatalf("tracked file %s contains CRLF line endings; LF is required", rel)
			}
		}
	})

	t.Run("EndToEndDoctorPassesCleanly", func(t *testing.T) {
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		if err := os.Chdir(root); err != nil {
			t.Fatalf("chdir %s: %v", root, err)
		}
		defer func() {
			_ = os.Chdir(origWD)
		}()

		var stdout, stderr bytes.Buffer
		code := runDoctor([]string{"--target", "main"}, &stdout, &stderr)
		if code != model.ExitPass {
			t.Fatalf("ratchet doctor --target main exited %d (want 0)\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
	})
}

func listTrackedFiles(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.Command("git", "-C", root, "ls-files")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			files = append(files, filepath.ToSlash(trimmed))
		}
	}
	if len(files) == 0 {
		t.Fatal("git ls-files returned no tracked files")
	}
	return files
}
