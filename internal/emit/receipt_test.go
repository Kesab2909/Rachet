package emit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestRenderJSONReceiptDeterminismAndNonNull(t *testing.T) {
	emptyReceipt := engine.EvaluationReceipt{
		ExitCode:     model.ExitPass,
		Verdict:      "pass",
		DecisionHash: strings.Repeat("a", 64),
	}

	raw, err := RenderJSONReceipt(emptyReceipt, true)
	if err != nil {
		t.Fatalf("RenderJSONReceipt(empty) error: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error: %v", err)
	}
	if decoded["schema_version"] != ReceiptSchemaVersion {
		t.Fatalf("schema_version = %v, want %q", decoded["schema_version"], ReceiptSchemaVersion)
	}
	for _, arrayField := range []string{"records", "resolved_debt", "expiring_waivers"} {
		if !strings.Contains(string(raw), `"`+arrayField+`": []`) {
			t.Fatalf("expected non-null empty array for %q in:\n%s", arrayField, string(raw))
		}
	}
	for _, mapField := range []string{"scanner_statuses", "scanner_versions", "durations_ms"} {
		if !strings.Contains(string(raw), `"`+mapField+`": {}`) {
			t.Fatalf("expected non-null empty map for %q in:\n%s", mapField, string(raw))
		}
	}

	// Verify SetEscapeHTML(false) preserves < and > cleanly
	rWithAngle := makeSummaryRecord(t, "semgrep", "xss", "app.go", "fn", "a < b && c > d", model.SeverityHigh, model.ClassNew, true, 5)
	rawHTML, err := RenderJSONReceipt(engine.EvaluationReceipt{
		ExitCode:      model.ExitRegressions,
		Verdict:       "block",
		BlockingCount: 1,
		NewCount:      1,
		Records:       []model.MatchRecord{rWithAngle},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawHTML, []byte("a < b && c > d")) {
		t.Fatalf("expected unescaped HTML angle brackets in JSON receipt: %s", string(rawHTML))
	}
}

func TestRenderSARIFAndIngestRoundTrip(t *testing.T) {
	rNew := makeSummaryRecord(t, "gitleaks", "aws-key", ".env", "line:1", "secret detected", model.SeverityHigh, model.ClassNew, true, 1)
	rNew.Finding.SecretRedacted = true
	rMod := makeSummaryRecord(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build", "bumped @v4", model.SeverityMedium, model.ClassLegacyModified, false, 12)
	rLegacy := makeSummaryRecord(t, "checkov", "CKV_1", "infra/iam.tf", "aws_iam_role.ci", "baselined legacy", model.SeverityCritical, model.ClassLegacy, false, 5)
	rWaived := makeSummaryRecord(t, "trivy", "CVE-1", "Dockerfile", "pkg:curl", "waived finding", model.SeverityHigh, model.ClassWaived, false, 2)

	receipt := engine.EvaluationReceipt{
		ExitCode:            model.ExitRegressions,
		Verdict:             "block",
		DecisionHash:        strings.Repeat("b", 64),
		BlockingCount:       1,
		NewCount:            1,
		LegacyModifiedCount: 1,
		LegacyCount:         1,
		WaivedCount:         1,
		Records:             []model.MatchRecord{rLegacy, rWaived, rMod, rNew},
	}

	sarifBytes, err := RenderSARIF(receipt)
	if err != nil {
		t.Fatalf("RenderSARIF() error: %v", err)
	}

	// Verify only ClassNew and ClassLegacyModified are emitted (not ClassLegacy or ClassWaived)
	if bytes.Contains(sarifBytes, []byte("baselined legacy")) || bytes.Contains(sarifBytes, []byte("waived finding")) {
		t.Fatalf("RenderSARIF leaked ClassLegacy or ClassWaived into SARIF output:\n%s", string(sarifBytes))
	}

	// Round-trip through ingest.ParseSARIF
	parsed, err := ingest.ParseSARIF(bytes.NewReader(sarifBytes), ingest.ParseOptions{})
	if err != nil {
		t.Fatalf("ingest.ParseSARIF(RenderSARIF) failed: %v\nSARIF:\n%s", err, string(sarifBytes))
	}
	if parsed.TotalResults != 2 || len(parsed.Findings) != 2 {
		t.Fatalf("expected 2 actionable findings from round-trip, got total=%d len=%d", parsed.TotalResults, len(parsed.Findings))
	}
	for i, f := range parsed.Findings {
		if err := f.Validate(); err != nil {
			t.Fatalf("round-trip Findings[%d].Validate() failed: %v", i, err)
		}
	}
}

func TestWriteArtifactFileAtomicAndSymlinkGuard(t *testing.T) {
	tmpDir := t.TempDir()
	receipt := engine.EvaluationReceipt{
		ExitCode:     model.ExitPass,
		Verdict:      "pass",
		DecisionHash: strings.Repeat("c", 64),
	}

	jsonPath := filepath.Join(tmpDir, "nested", "dir", "receipt.json")
	if err := WriteJSONReceiptFile(jsonPath, receipt); err != nil {
		t.Fatalf("WriteJSONReceiptFile() error: %v", err)
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("expected receipt file at %q: %v", jsonPath, err)
	}

	sarifPath := filepath.Join(tmpDir, "nested", "dir", "ratchet.sarif")
	if err := WriteSARIFFile(sarifPath, receipt); err != nil {
		t.Fatalf("WriteSARIFFile() error: %v", err)
	}
	if _, err := os.Stat(sarifPath); err != nil {
		t.Fatalf("expected sarif file at %q: %v", sarifPath, err)
	}

	// Reject directory target
	if err := WriteArtifactFile(tmpDir, []byte("x")); err == nil {
		t.Fatal("expected error when writing artifact to directory")
	}

	// Reject symlink target
	target := filepath.Join(tmpDir, "real.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(tmpDir, "link.json")
	if err := os.Symlink(target, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks require elevated privileges on Windows: %v", err)
		}
		t.Fatal(err)
	}
	if err := WriteArtifactFile(linkPath, []byte("overwrite")); err == nil {
		t.Fatal("expected error when writing artifact to symlink")
	}
}
