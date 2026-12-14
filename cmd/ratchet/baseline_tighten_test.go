package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

func chdirTemp(t *testing.T) string {
	t.Helper()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() failed: %v", err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("os.Chdir(%q) failed: %v", tmp, err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	return tmp
}

func TestParseToolInputs(t *testing.T) {
	specs, err := parseToolInputs([]string{
		"zizmor=reports/zizmor.sarif",
		"trivy-json=reports/trivy.json",
		"trivy:trivy-json=reports/trivy2.json",
		"checkov-json=reports/checkov.json",
		"gitleaks-json=reports/gitleaks.json",
	})
	if err != nil {
		t.Fatalf("parseToolInputs() unexpected error: %v", err)
	}
	if len(specs) != 5 {
		t.Fatalf("len(specs) = %d, want 5", len(specs))
	}
	want := []toolInputSpec{
		{ToolOverride: "zizmor", Format: "sarif", Path: "reports/zizmor.sarif"},
		{ToolOverride: "trivy", Format: "trivy-json", Path: "reports/trivy.json"},
		{ToolOverride: "trivy", Format: "trivy-json", Path: "reports/trivy2.json"},
		{ToolOverride: "checkov", Format: "checkov-json", Path: "reports/checkov.json"},
		{ToolOverride: "gitleaks", Format: "gitleaks-json", Path: "reports/gitleaks.json"},
	}
	for i := range want {
		if specs[i] != want[i] {
			t.Errorf("specs[%d] = %+v, want %+v", i, specs[i], want[i])
		}
	}

	invalidCases := []string{
		"zizmor",
		"=path.sarif",
		"zizmor=",
		":sarif=path.sarif",
		"zizmor:=path.sarif",
		"-json=path.json",
		"zizmor:unknown=path.sarif",
	}
	for _, bad := range invalidCases {
		if _, err := parseToolInputs([]string{bad}); err == nil {
			t.Errorf("parseToolInputs(%q) expected error, got nil", bad)
		}
	}
}

func TestBaselineInitCommand(t *testing.T) {
	tmp := chdirTemp(t)

	zizmorSARIF := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "1.0.0" } },
    "results": [{
      "ruleId": "unpinned-uses",
      "level": "warning",
      "message": { "text": "action is not pinned to a full length commit SHA" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": ".github/workflows/ci.yml" },
          "region": {
            "startLine": 10,
            "snippet": { "text": "uses: actions/checkout@v3" }
          }
        },
        "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[checkout]" }]
      }]
    }]
  }]
}`

	trivyJSON := `{
  "SchemaVersion": 2,
  "Results": [{
    "Target": "Dockerfile",
    "Misconfigurations": [{
      "ID": "DS002",
      "AVDID": "AVD-DS-0002",
      "Title": "Image user should not be 'root'",
      "Severity": "HIGH",
      "CauseMetadata": {
        "Resource": "USER",
        "StartLine": 1,
        "EndLine": 1
      }
    }]
  }]
}`

	zizmorPath := filepath.Join(tmp, "zizmor.sarif")
	trivyPath := filepath.Join(tmp, "trivy.json")
	if err := os.WriteFile(zizmorPath, []byte(zizmorSARIF), 0o600); err != nil {
		t.Fatalf("write zizmor.sarif: %v", err)
	}
	if err := os.WriteFile(trivyPath, []byte(trivyJSON), 0o600); err != nil {
		t.Fatalf("write trivy.json: %v", err)
	}

	// Missing subcommand fails closed with ExitConfigError (4).
	var stdout, stderr bytes.Buffer
	code := run([]string{"baseline"}, &stdout, &stderr)
	if code != int(model.ExitConfigError) {
		t.Fatalf("run([baseline]) code = %d, want %d (stderr=%q)", code, model.ExitConfigError, stderr.String())
	}

	// First init with --write-policy and --json succeeds.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"baseline", "init",
		"--input", "zizmor=" + zizmorPath,
		"--input", "trivy-json=" + trivyPath,
		"--version", "zizmor=1.2.3",
		"--write-policy",
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("baseline init code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	var summary baselineInitSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode JSON summary: %v (raw=%q)", err, stdout.String())
	}
	if summary.Status != "initialized" || summary.EntryCount != 2 || summary.TotalFindings != 2 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.Tools) != 2 || summary.Tools[0] != "trivy" || summary.Tools[1] != "zizmor" {
		t.Fatalf("unexpected summary tools: %v", summary.Tools)
	}

	// Verify baseline.json on disk is valid and passes integrity verification.
	bf, err := baseline.ReadBaselineFile(filepath.Join(tmp, ".github", "ratchet", "baseline.json"), 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile failed: %v", err)
	}
	if bf.EntryCount != 2 {
		t.Fatalf("bf.EntryCount = %d, want 2", bf.EntryCount)
	}
	if bf.ScannerVersions["zizmor"] != "1.2.3" {
		t.Fatalf("ScannerVersions[zizmor] = %q, want 1.2.3", bf.ScannerVersions["zizmor"])
	}

	// Verify starter .ratchet.yml was written and is valid.
	pol, err := policy.ReadPolicyFile(filepath.Join(tmp, ".ratchet.yml"))
	if err != nil {
		t.Fatalf("ReadPolicyFile failed: %v", err)
	}
	if pol.Version != 2 || pol.DefaultMode != model.ModeShadow {
		t.Fatalf("unexpected starter policy: %+v", pol)
	}

	// Second run without --force must fail with ExitConfigError (4).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"baseline", "init",
		"--input", "zizmor=" + zizmorPath,
	}, &stdout, &stderr)
	if code != int(model.ExitConfigError) {
		t.Fatalf("second baseline init without --force code = %d, want %d", code, model.ExitConfigError)
	}
	if !strings.Contains(stderr.String(), "--force") {
		t.Fatalf("expected --force hint in stderr, got %q", stderr.String())
	}

	// Third run with --force succeeds.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"baseline", "init",
		"--input", "zizmor=" + zizmorPath,
		"--force",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("baseline init --force code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
}

func TestTightenCommand(t *testing.T) {
	tmp := chdirTemp(t)

	initialZizmor := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "1.0.0" } },
    "results": [
      {
        "ruleId": "unpinned-uses",
        "level": "warning",
        "message": { "text": "unpinned action 1" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 10, "snippet": { "text": "uses: actions/checkout@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[step1]" }]
        }]
      },
      {
        "ruleId": "unpinned-uses",
        "level": "warning",
        "message": { "text": "unpinned action 2" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 20, "snippet": { "text": "uses: actions/setup-go@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[step2]" }]
        }]
      },
      {
        "ruleId": "unpinned-uses",
        "level": "warning",
        "message": { "text": "unpinned action 3" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 30, "snippet": { "text": "uses: actions/cache@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[step3]" }]
        }]
      }
    ]
  }]
}`

	initialCheckov := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "checkov", "version": "3.0.0" } },
    "results": [
      {
        "ruleId": "CKV_AWS_274",
        "level": "error",
        "message": { "text": "IAM role issue" },
        "properties": { "resource": "aws_iam_role.a" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": "infra/iam.tf" },
            "region": { "startLine": 5, "snippet": { "text": "resource \"aws_iam_role\" \"a\" {}" } }
          }
        }]
      },
      {
        "ruleId": "CKV_AWS_23",
        "level": "warning",
        "message": { "text": "SG description" },
        "properties": { "resource": "aws_security_group.b" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": "infra/sg.tf" },
            "region": { "startLine": 12, "snippet": { "text": "resource \"aws_security_group\" \"b\" {}" } }
          }
        }]
      }
    ]
  }]
}`

	// Updated zizmor: step1 unchanged, step2 modified (@v3 -> @v4), step3 fixed (removed).
	updatedZizmor := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "1.0.0" } },
    "results": [
      {
        "ruleId": "unpinned-uses",
        "level": "warning",
        "message": { "text": "unpinned action 1" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 10, "snippet": { "text": "uses: actions/checkout@v3" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[step1]" }]
        }]
      },
      {
        "ruleId": "unpinned-uses",
        "level": "warning",
        "message": { "text": "unpinned action 2" },
        "locations": [{
          "physicalLocation": {
            "artifactLocation": { "uri": ".github/workflows/ci.yml" },
            "region": { "startLine": 20, "snippet": { "text": "uses: actions/setup-go@v4" } }
          },
          "logicalLocations": [{ "fullyQualifiedName": "jobs.build.steps[step2]" }]
        }]
      }
    ]
  }]
}`

	zizmorInitPath := filepath.Join(tmp, "zizmor-init.sarif")
	checkovInitPath := filepath.Join(tmp, "checkov-init.sarif")
	zizmorUpdatedPath := filepath.Join(tmp, "zizmor-updated.sarif")
	for p, content := range map[string]string{
		zizmorInitPath:    initialZizmor,
		checkovInitPath:   initialCheckov,
		zizmorUpdatedPath: updatedZizmor,
	} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"baseline", "init",
		"--input", "zizmor=" + zizmorInitPath,
		"--input", "checkov=" + checkovInitPath,
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("baseline init code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	baselinePath := filepath.Join(tmp, ".github", "ratchet", "baseline.json")
	beforeBF, err := baseline.ReadBaselineFile(baselinePath, 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile(before) failed: %v", err)
	}
	if totalEntryFindings(beforeBF.Entries) != 5 {
		t.Fatalf("before total findings = %d, want 5", totalEntryFindings(beforeBF.Entries))
	}

	var oldStep2Hash model.DetailHash
	for _, e := range beforeBF.Entries {
		if e.Tool == "zizmor" && strings.Contains(e.Anchor, "step2") {
			oldStep2Hash = e.DetailHash
		}
	}
	if oldStep2Hash == "" {
		t.Fatal("failed to locate step2 entry in initial baseline")
	}

	// Dry-run tighten must report changes without modifying disk.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"tighten",
		"--input", "zizmor=" + zizmorUpdatedPath,
		"--dry-run",
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("tighten --dry-run code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	var drySummary tightenSummary
	if err := json.Unmarshal(stdout.Bytes(), &drySummary); err != nil {
		t.Fatalf("decode dry-run JSON: %v", err)
	}
	if !drySummary.DryRun || drySummary.BeforeTotal != 5 || drySummary.AfterTotal != 4 || drySummary.RemovedTotal != 1 || drySummary.ModifiedEntries != 1 {
		t.Fatalf("unexpected dry-run summary: %+v", drySummary)
	}

	diskAfterDry, err := baseline.ReadBaselineFile(baselinePath, 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile after dry-run failed: %v", err)
	}
	if diskAfterDry.IntegrityHash != beforeBF.IntegrityHash {
		t.Fatalf("dry-run modified baseline on disk: hash %s != %s", diskAfterDry.IntegrityHash, beforeBF.IntegrityHash)
	}

	// Real tighten updates baseline.json atomically.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"tighten",
		"--input", "zizmor=" + zizmorUpdatedPath,
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("tighten code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	afterBF, err := baseline.ReadBaselineFile(baselinePath, 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile(after) failed: %v", err)
	}
	if totalEntryFindings(afterBF.Entries) != 4 {
		t.Fatalf("after total findings = %d, want 4", totalEntryFindings(afterBF.Entries))
	}

	zizmorCount := 0
	checkovCount := 0
	var newStep2Hash model.DetailHash
	var step2PK model.PrimaryKey
	for _, e := range afterBF.Entries {
		switch e.Tool {
		case "zizmor":
			zizmorCount += e.Count
			if strings.Contains(e.Anchor, "step2") {
				newStep2Hash = e.DetailHash
				step2PK = e.PrimaryKey
			}
		case "checkov":
			checkovCount += e.Count
		}
	}
	if zizmorCount != 2 {
		t.Fatalf("zizmorCount = %d, want 2", zizmorCount)
	}
	if checkovCount != 2 {
		t.Fatalf("checkovCount = %d, want 2 (un-scanned tool must be preserved)", checkovCount)
	}
	if newStep2Hash == "" || newStep2Hash == oldStep2Hash {
		t.Fatalf("expected step2 detail_hash to update: old=%s new=%s", oldStep2Hash, newStep2Hash)
	}

	allowed := map[model.PrimaryKey]map[model.DetailHash]bool{
		step2PK: {newStep2Hash: true},
	}
	if _, err := baseline.VerifyMonotonicSubset(afterBF, beforeBF, allowed); err != nil {
		t.Fatalf("VerifyMonotonicSubset failed: %v", err)
	}

	// Tampered baseline.json must fail closed with ExitIntegrityFail (2).
	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatalf("ReadFile(baseline.json): %v", err)
	}
	tampered := strings.Replace(string(raw), afterBF.IntegrityHash, strings.Repeat("0", 64), 1)
	if err := os.WriteFile(baselinePath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered baseline: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"tighten",
		"--input", "zizmor=" + zizmorUpdatedPath,
	}, &stdout, &stderr)
	if code != int(model.ExitIntegrityFail) {
		t.Fatalf("tighten on tampered baseline code = %d, want %d (stderr=%q)", code, model.ExitIntegrityFail, stderr.String())
	}
}
