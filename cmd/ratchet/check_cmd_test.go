package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/model"
)

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Ratchet Test",
		"GIT_AUTHOR_EMAIL=ratchet@example.com",
		"GIT_COMMITTER_NAME=Ratchet Test",
		"GIT_COMMITTER_EMAIL=ratchet@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func setupCheckTestRepo(t *testing.T) (string, string, string) {
	t.Helper()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd(): %v", err)
	}
	repoDir := t.TempDir()
	if err := os.Chdir(repoDir); err != nil {
		t.Fatalf("os.Chdir(%q): %v", repoDir, err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	runGitTest(t, repoDir, "init", "-b", "main")
	runGitTest(t, repoDir, "config", "user.name", "Ratchet Test")
	runGitTest(t, repoDir, "config", "user.email", "ratchet@example.com")

	writeTestFile(t, filepath.Join(repoDir, ".github", "workflows", "ci.yml"), `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
`)

	writeTestFile(t, filepath.Join(repoDir, ".ratchet.yml"), `version: 2
default_mode: enforce
fail_on: high
scope: changed
tools:
  zizmor:
    mode: enforce
`)

	legacySARIF := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "1.0.0" } },
    "results": [{
      "ruleId": "unpinned-uses",
      "level": "error",
      "message": { "text": "legacy unpinned action" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": ".github/workflows/ci.yml" },
          "region": {
            "startLine": 7,
            "snippet": { "text": "uses: actions/checkout@v3" }
          }
        },
        "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[checkout]" }]
      }]
    }]
  }]
}`

	artifactsDir := t.TempDir()
	legacySARIFPath := filepath.Join(artifactsDir, "zizmor-legacy.sarif")
	writeTestFile(t, legacySARIFPath, legacySARIF)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"baseline", "init",
		"--input", "zizmor=" + legacySARIFPath,
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("baseline init failed: code=%d stderr=%q", code, stderr.String())
	}

	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "initial main with enforce policy and baseline")

	return repoDir, artifactsDir, legacySARIFPath
}

func TestCheckTargetBranchAuthorityAndTamperFailClosed(t *testing.T) {
	repoDir, _, legacySARIFPath := setupCheckTestRepo(t)

	runGitTest(t, repoDir, "checkout", "-b", "feature/tamper")

	// PR tries to weaken .ratchet.yml to shadow and inflate baseline.json.
	writeTestFile(t, filepath.Join(repoDir, ".ratchet.yml"), `version: 2
default_mode: shadow
fail_on: critical
`)

	inflatedSARIF := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "1.0.0" } },
    "results": [
      {
        "ruleId": "unpinned-uses",
        "level": "error",
        "message": { "text": "legacy unpinned action" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 7, "snippet": { "text": "uses: actions/checkout@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[checkout]" }]
        }]
      },
      {
        "ruleId": "unpinned-uses",
        "level": "error",
        "message": { "text": "unapproved new finding added to PR baseline" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 8, "snippet": { "text": "uses: actions/setup-go@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[setup]" }]
        }]
      }
    ]
  }]
}`
	inflatedPath := filepath.Join(t.TempDir(), "inflated.sarif")
	writeTestFile(t, inflatedPath, inflatedSARIF)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"baseline", "init",
		"--input", "zizmor=" + inflatedPath,
		"--force",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("baseline init --force failed: %d (%s)", code, stderr.String())
	}

	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "pr attempts to weaken policy and inflate baseline")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"check",
		"--local",
		"--target", "main",
		"--input", "zizmor=" + legacySARIFPath,
	}, &stdout, &stderr)
	if code != int(model.ExitIntegrityFail) {
		t.Fatalf("expected ExitIntegrityFail (2) on PR baseline inflation, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
}

func TestCheckPassBlockOutputsAndPRComment(t *testing.T) {
	repoDir, artifactsDir, legacySARIFPath := setupCheckTestRepo(t)

	runGitTest(t, repoDir, "checkout", "-b", "feature/change")
	writeTestFile(t, filepath.Join(repoDir, ".github", "workflows", "ci.yml"), `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-go@v3
`)
	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "add setup-go step")

	// 1. Clean PR pass with only legacy baselined finding.
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"check",
		"--local",
		"--target", "main",
		"--input", "zizmor=" + legacySARIFPath,
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("clean PR check code = %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}

	// 2. Net-new high regression blocks with exit 1 and emits all artifacts + PR comment.
	newFindingSARIF := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "1.0.0" } },
    "results": [
      {
        "ruleId": "unpinned-uses",
        "level": "error",
        "message": { "text": "legacy unpinned action" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 7, "snippet": { "text": "uses: actions/checkout@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[checkout]" }]
        }]
      },
      {
        "ruleId": "unpinned-uses",
        "level": "error",
        "message": { "text": "new unpinned setup-go action" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 8, "snippet": { "text": "uses: actions/setup-go@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[setup-go]" }]
        }]
      }
    ]
  }]
}`
	newSARIFPath := filepath.Join(artifactsDir, "zizmor-new.sarif")
	writeTestFile(t, newSARIFPath, newFindingSARIF)

	var (
		gotListCall   bool
		gotCreateCall bool
		postedBody    string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/42/comments":
			gotListCall = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/42/comments":
			gotCreateCall = true
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			postedBody = payload.Body
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":101,"html_url":"https://github.com/acme/app/pull/42#issuecomment-101"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	receiptOut := filepath.Join(artifactsDir, "receipt.json")
	sarifOut := filepath.Join(artifactsDir, "ratchet.sarif")
	summaryOut := filepath.Join(artifactsDir, "summary.md")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"check",
		"--local",
		"--target", "main",
		"--input", "zizmor=" + newSARIFPath,
		"--receipt-out", receiptOut,
		"--sarif-out", sarifOut,
		"--summary-out", summaryOut,
		"--annotations",
		"--comment",
		"--pr-number", "42",
		"--repo", "acme/app",
		"--github-token", "test-token",
		"--github-api-url", srv.URL,
	}, &stdout, &stderr)
	if code != int(model.ExitRegressions) {
		t.Fatalf("regression check code = %d, want %d (stdout=%q stderr=%q)", code, model.ExitRegressions, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), "::error ") {
		t.Fatalf("expected ::error annotation in stdout, got %q", stdout.String())
	}
	if !gotListCall || !gotCreateCall || !strings.Contains(postedBody, emit.PRCommentMarker) {
		t.Fatalf("PR comment upsert failed: list=%v create=%v body=%q", gotListCall, gotCreateCall, postedBody)
	}

	for _, outFile := range []string{receiptOut, sarifOut, summaryOut} {
		info, err := os.Stat(outFile)
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty output file %q: err=%v", outFile, err)
		}
	}

	var doc emit.ReceiptDocument
	rawReceipt, err := os.ReadFile(receiptOut)
	if err != nil {
		t.Fatalf("ReadFile(receipt.json): %v", err)
	}
	if err := json.Unmarshal(rawReceipt, &doc); err != nil {
		t.Fatalf("unmarshal receipt.json: %v", err)
	}
	if doc.ExitCode != model.ExitRegressions || doc.Counts.Blocking != 1 || doc.Counts.New != 1 {
		t.Fatalf("unexpected receipt counts: %+v", doc.Counts)
	}
}

func TestCheckModeAwareScannerCrash(t *testing.T) {
	setupCheckTestRepo(t)

	// In enforce mode, --tool-status zizmor=failed exits 3 (ExitScannerError).
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"check",
		"--local",
		"--target", "main",
		"--tool-status", "zizmor=failed",
	}, &stdout, &stderr)
	if code != int(model.ExitScannerError) {
		t.Fatalf("enforce mode failed scanner code = %d, want %d (stderr=%q)", code, model.ExitScannerError, stderr.String())
	}

	// In warn mode, --tool-status zizmor=failed exits 0 with degraded status in receipt.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"check",
		"--local",
		"--target", "main",
		"--mode", "warn",
		"--tool-status", "zizmor=failed",
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("warn mode failed scanner code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	var doc emit.ReceiptDocument
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal --json receipt: %v (raw=%q)", err, stdout.String())
	}
	if doc.ScannerStatuses["zizmor"] != model.ScannerDegraded {
		t.Fatalf("ScannerStatuses[zizmor] = %q, want %q", doc.ScannerStatuses["zizmor"], model.ScannerDegraded)
	}
}

func TestCheckInlineSuppressionBlocks(t *testing.T) {
	repoDir, _, legacySARIFPath := setupCheckTestRepo(t)

	runGitTest(t, repoDir, "checkout", "-b", "feature/suppression")
	writeTestFile(t, filepath.Join(repoDir, ".github", "workflows", "ci.yml"), `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3 # zizmor: ignore[unpinned-uses]
`)
	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "add inline zizmor suppression")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"check",
		"--local",
		"--target", "main",
		"--input", "zizmor=" + legacySARIFPath,
	}, &stdout, &stderr)
	if code != int(model.ExitRegressions) {
		t.Fatalf("inline suppression check code = %d, want %d (stdout=%q stderr=%q)", code, model.ExitRegressions, stdout.String(), stderr.String())
	}
}
