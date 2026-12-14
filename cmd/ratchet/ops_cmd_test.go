package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/evidence"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestRebaseCommand(t *testing.T) {
	repoDir, _, _ := setupCheckTestRepo(t)
	baselinePath := filepath.Join(repoDir, ".github", "ratchet", "baseline.json")
	bf, err := baseline.ReadBaselineFile(baselinePath, 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile: %v", err)
	}
	oldPK := bf.Entries[0].PrimaryKey
	newPK, err := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[checkout_renamed]")
	if err != nil {
		t.Fatalf("NewPrimaryKey: %v", err)
	}

	outBaseline := ".github/ratchet/rebased-baseline.json"
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"rebase",
		"--map", string(oldPK) + "=" + string(newPK),
		"--out-baseline", outBaseline,
		"--reason", "step renamed in workflow",
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("rebase code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	var summary rebaseSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal rebase JSON: %v", err)
	}
	if summary.MappingCount != 1 || summary.OutBaseline != outBaseline {
		t.Fatalf("unexpected rebase summary: %+v", summary)
	}

	migratedBF, err := baseline.ReadBaselineFile(filepath.Join(repoDir, outBaseline), 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile(rebased): %v", err)
	}
	if migratedBF.Entries[0].PrimaryKey != newPK {
		t.Fatalf("migrated PK = %q, want %q", migratedBF.Entries[0].PrimaryKey, newPK)
	}

	// Unknown old PrimaryKey must fail closed with ExitIntegrityFail (2).
	missingOld, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[nonexistent]")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"rebase",
		"--map", string(missingOld) + "=" + string(newPK),
	}, &stdout, &stderr)
	if code != int(model.ExitIntegrityFail) {
		t.Fatalf("rebase unknown key code = %d, want %d", code, model.ExitIntegrityFail)
	}

	// Malformed --map must fail closed with ExitConfigError (4).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"rebase", "--map", "malformed"}, &stdout, &stderr)
	if code != int(model.ExitConfigError) {
		t.Fatalf("rebase malformed map code = %d, want %d", code, model.ExitConfigError)
	}
}

func TestMigrateCommand(t *testing.T) {
	repoDir, artifactsDir, _ := setupCheckTestRepo(t)

	// Upgraded zizmor v2 renames ruleId from unpinned-uses -> unpinned-action, keeping same anchor/snippet.
	upgradedSARIF := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor", "version": "2.0.0" } },
    "results": [{
      "ruleId": "unpinned-action",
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
	upgradedPath := filepath.Join(artifactsDir, "zizmor-v2.sarif")
	writeTestFile(t, upgradedPath, upgradedSARIF)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"migrate",
		"--to", "zizmor=" + upgradedPath,
		"--out-baseline", ".github/ratchet/migrated-baseline.json",
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("migrate code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	var summary migrateSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal migrate JSON: %v", err)
	}
	if summary.MappingCount != 1 || summary.MappedCount != 1 || summary.UnmappedCount != 0 {
		t.Fatalf("unexpected migrate summary: %+v", summary)
	}

	migratedBF, err := baseline.ReadBaselineFile(filepath.Join(repoDir, ".github", "ratchet", "migrated-baseline.json"), 0)
	if err != nil {
		t.Fatalf("ReadBaselineFile(migrated): %v", err)
	}
	if migratedBF.Entries[0].RuleID != "unpinned-action" {
		t.Fatalf("migrated RuleID = %q, want unpinned-action", migratedBF.Entries[0].RuleID)
	}
}

func TestEvidenceCommand(t *testing.T) {
	setupCheckTestRepo(t)
	month := time.Now().UTC().Format("2006-01")
	outDir := filepath.Join(t.TempDir(), "evidence-out")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"evidence",
		"--month", month,
		"--target", "main",
		"--out", outDir,
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("evidence code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	var report evidence.EvidenceReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal evidence JSON: %v", err)
	}
	if report.Month != month || report.EvidenceHash == "" || report.PolicyHash == "" {
		t.Fatalf("unexpected evidence report: %+v", report)
	}

	for _, name := range []string{
		"evidence-" + month + ".json",
		"evidence-" + month + ".md",
		"SHA256SUMS",
	} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("expected evidence file %q: %v", name, err)
		}
	}

	// Invalid month must fail closed with ExitConfigError (4).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"evidence", "--month", "invalid", "--out", outDir}, &stdout, &stderr)
	if code != int(model.ExitConfigError) {
		t.Fatalf("evidence invalid month code = %d, want %d", code, model.ExitConfigError)
	}
}

func TestExplainCommand(t *testing.T) {
	repoDir, artifactsDir, _ := setupCheckTestRepo(t)
	runGitTest(t, repoDir, "checkout", "-b", "feature/explain")

	newSARIF := `{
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
        "message": { "text": "new unpinned action" },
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
	sarifPath := filepath.Join(artifactsDir, "zizmor.sarif")
	receiptPath := filepath.Join(artifactsDir, "receipt.json")
	writeTestFile(t, sarifPath, newSARIF)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"check",
		"--local",
		"--target", "main",
		"--input", "zizmor=" + sarifPath,
		"--receipt-out", receiptPath,
	}, &stdout, &stderr)
	if code != int(model.ExitRegressions) {
		t.Fatalf("check code = %d, want 1", code)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"explain",
		"--receipt", receiptPath,
		"--only-blocking",
		"--json",
	}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("explain code = %d, want 0 (stderr=%q)", code, stderr.String())
	}

	var summary explainSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal explain JSON: %v", err)
	}
	if summary.TotalMatched != 1 || !summary.Findings[0].Blocking || summary.Findings[0].Classification != model.ClassNew {
		t.Fatalf("unexpected explain summary: %+v", summary)
	}

	// Malformed receipt must fail closed with ExitIntegrityFail (2).
	badReceipt := filepath.Join(artifactsDir, "bad-receipt.json")
	writeTestFile(t, badReceipt, `{"schema_version":"999"}`)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"explain", "--receipt", badReceipt}, &stdout, &stderr)
	if code != int(model.ExitIntegrityFail) {
		t.Fatalf("explain bad schema code = %d, want %d", code, model.ExitIntegrityFail)
	}
}

func TestDoctorCommand(t *testing.T) {
	repoDir, _, _ := setupCheckTestRepo(t)

	// Healthy repo with CODEOWNERS missing -> exits 0 with WARN on codeowners.
	var stdout, stderr bytes.Buffer
	code := run([]string{"doctor", "--local", "--target", "main", "--json"}, &stdout, &stderr)
	if code != int(model.ExitPass) {
		t.Fatalf("doctor code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	var summary doctorSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	foundCodeownersWarn := false
	for _, chk := range summary.Checks {
		if chk.Name == "codeowners" && chk.Status == "WARN" {
			foundCodeownersWarn = true
		}
	}
	if !foundCodeownersWarn {
		t.Fatalf("expected codeowners WARN when .github/CODEOWNERS is missing: %+v", summary.Checks)
	}

	// Tamper baseline.json on target branch -> doctor must exit 2 (ExitIntegrityFail).
	baselinePath := filepath.Join(repoDir, ".github", "ratchet", "baseline.json")
	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatalf("ReadFile(baseline.json): %v", err)
	}
	tampered := strings.Replace(string(raw), `"integrity_hash": "`, `"integrity_hash": "0000`, 1)
	if tampered == string(raw) {
		tampered = `{"schema_version":"2","entry_count":0,"integrity_hash":"` + strings.Repeat("0", 64) + `","entries":[]}`
	}
	writeTestFile(t, baselinePath, tampered)
	runGitTest(t, repoDir, "add", ".github/ratchet/baseline.json")
	runGitTest(t, repoDir, "commit", "-m", "tamper baseline on main")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--local", "--target", "main"}, &stdout, &stderr)
	if code != int(model.ExitIntegrityFail) {
		t.Fatalf("doctor on tampered baseline code = %d, want %d (stdout=%q stderr=%q)", code, model.ExitIntegrityFail, stdout.String(), stderr.String())
	}
}
