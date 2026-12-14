package emit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

func makeSummaryRecord(t *testing.T, tool, ruleID, file, anchor, msg string, sev model.Severity, class model.Classification, blocking bool, line int) model.MatchRecord {
	t.Helper()
	pk, err := model.NewPrimaryKey(tool, ruleID, file, anchor)
	if err != nil {
		t.Fatal(err)
	}
	return model.MatchRecord{
		Finding: model.Finding{
			Tool:       tool,
			RuleID:     ruleID,
			File:       file,
			Anchor:     anchor,
			PrimaryKey: pk,
			DetailHash: model.ComputeDetailHash(msg),
			Severity:   sev,
			Message:    msg,
			Span:       model.SourceSpan{StartLine: line},
		},
		Classification: class,
		Blocking:       blocking,
	}
}

func TestRenderAnnotationsCappingAndRanking(t *testing.T) {
	var records []model.MatchRecord
	// 15 blocking errors: 5 medium, 5 high, 5 critical (placed in reverse order to verify severity ranking!)
	for i := 0; i < 5; i++ {
		records = append(records, makeSummaryRecord(t, "checkov", fmt.Sprintf("MED_%d", i), "a.tf", fmt.Sprintf("r.m%d", i), "med", model.SeverityMedium, model.ClassNew, true, i+1))
	}
	for i := 0; i < 5; i++ {
		records = append(records, makeSummaryRecord(t, "checkov", fmt.Sprintf("HIGH_%d", i), "a.tf", fmt.Sprintf("r.h%d", i), "high", model.SeverityHigh, model.ClassNew, true, i+10))
	}
	for i := 0; i < 5; i++ {
		records = append(records, makeSummaryRecord(t, "checkov", fmt.Sprintf("CRIT_%d", i), "a.tf", fmt.Sprintf("r.c%d", i), "crit", model.SeverityCritical, model.ClassNew, true, i+20))
	}
	// 12 non-blocking warnings (new + legacy-modified)
	for i := 0; i < 6; i++ {
		records = append(records, makeSummaryRecord(t, "zizmor", fmt.Sprintf("WARN_NEW_%d", i), "ci.yml", fmt.Sprintf("j.n%d", i), "warn-new", model.SeverityMedium, model.ClassNew, false, i+1))
		records = append(records, makeSummaryRecord(t, "zizmor", fmt.Sprintf("WARN_MOD_%d", i), "ci.yml", fmt.Sprintf("j.m%d", i), "warn-mod", model.SeverityHigh, model.ClassLegacyModified, false, i+20))
	}
	// 50 ClassLegacy items (must NOT emit annotations)
	for i := 0; i < 50; i++ {
		records = append(records, makeSummaryRecord(t, "trivy", fmt.Sprintf("LEG_%d", i), "go.mod", fmt.Sprintf("pkg:%d", i), "legacy", model.SeverityCritical, model.ClassLegacy, false, 1))
	}

	receipt := engine.EvaluationReceipt{
		ExitCode:            model.ExitRegressions,
		Verdict:             "block",
		BlockingCount:       15,
		NewCount:            21,
		LegacyModifiedCount: 6,
		LegacyCount:         50,
		Records:             records,
	}

	var buf bytes.Buffer
	sum, err := WriteAnnotations(&buf, receipt, AnnotationOptions{})
	if err != nil {
		t.Fatalf("WriteAnnotations() error: %v", err)
	}
	if sum.EmittedErrors != 10 || sum.EmittedWarnings != 10 || sum.OmittedCount != 7 {
		t.Fatalf("unexpected annotation summary: %+v", sum)
	}
	if len(sum.Lines) != 21 {
		t.Fatalf("len(Lines) = %d, want 21 (10 error + 10 warning + 1 notice)", len(sum.Lines))
	}

	// First 5 error lines must be CRIT_0..CRIT_4 (highest severity first)
	for i := 0; i < 5; i++ {
		if !strings.HasPrefix(sum.Lines[i], "::error ") || !strings.Contains(sum.Lines[i], fmt.Sprintf("CRIT_%d", i)) {
			t.Fatalf("Lines[%d] expected CRIT_%d error, got %q", i, i, sum.Lines[i])
		}
	}
	// Final line must be ::notice
	if !strings.HasPrefix(sum.Lines[20], "::notice ") || !strings.Contains(sum.Lines[20], "7 additional finding(s)") {
		t.Fatalf("expected final ::notice summarizing 7 omitted, got %q", sum.Lines[20])
	}
}

func TestAnnotationsCommandInjectionNeutralization(t *testing.T) {
	rec := makeSummaryRecord(
		t,
		"zizmor",
		"R001",
		"workflows/ci.yml%0A::set-env name=EVIL::1",
		"jobs.build",
		"bad\n::add-mask::foo",
		model.SeverityHigh,
		model.ClassNew,
		true,
		12,
	)

	sum := RenderAnnotations(engine.EvaluationReceipt{Records: []model.MatchRecord{rec}}, AnnotationOptions{})
	if len(sum.Lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(sum.Lines))
	}
	line := sum.Lines[0]
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("annotation line contains raw newline: %q", line)
	}
	if !strings.Contains(line, "%250A%3A%3Aset-env") || !strings.Contains(line, "%0A::add-mask::foo") {
		t.Fatalf("expected escaped workflow command sequences, got %q", line)
	}
}

func TestRenderStepSummaryCompletenessAndSanitization(t *testing.T) {
	bRec := makeSummaryRecord(t, "zizmor", "R001", ".github/workflows/ci.yml", "jobs.deploy", "<script>alert(1)</script> @admin", model.SeverityCritical, model.ClassNew, true, 15)
	lmRec := makeSummaryRecord(t, "checkov", "CKV_1", "infra/iam.tf", "aws_iam_role.ci", "escalated", model.SeverityHigh, model.ClassLegacyModified, false, 8)
	lmRec.SeverityEscalated = true
	lmRec.BaselineEntry = &model.BaselineEntry{Severity: model.SeverityMedium}

	receipt := engine.EvaluationReceipt{
		ExitCode:            model.ExitRegressions,
		Verdict:             "block",
		DecisionHash:        strings.Repeat("ab", 32),
		BootstrapMode:       true,
		BaseAheadWarning:    true,
		BlockingCount:       1,
		NewCount:            1,
		LegacyModifiedCount: 1,
		FixedCount:          2,
		RemovedCount:        1,
		ExcludedCount:       1,
		ExpiredWaiverHits:   1,
		Records:             []model.MatchRecord{bRec, lmRec},
		ToolStatuses: map[string]model.ScannerStatus{
			"zizmor": model.ScannerOK,
			"trivy":  model.ScannerDegraded,
		},
		ScannerVersions: map[string]string{"zizmor": "1.11.0"},
		DurationsMS:     map[string]int64{"zizmor": 420},
		ExpiringWaivers: []policy.WaiverStatus{
			{
				Waiver: policy.Waiver{
					PrimaryKey: lmRec.Finding.PrimaryKey,
					Ticket:     "SEC-99",
					Owner:      "@sec-team",
					ExpiresOn:  "2026-12-20",
				},
				Active:        true,
				ExpiringSoon:  true,
				DaysRemaining: 5,
			},
		},
		SuppressionAudit: &policy.SuppressionAuditResult{
			Mode:     model.ModeEnforce,
			MaxNew:   0,
			NewCount: 1,
			Blocking: true,
			Added: []policy.SuppressionFinding{
				{Kind: policy.SuppressionZizmor, Tool: "zizmor", File: ".github/workflows/ci.yml", Line: 15, Directive: "# zizmor: ignore[R001]"},
			},
		},
	}

	md := RenderStepSummary(receipt, AnnotationOptions{})
	for _, want := range []string{
		"Ratchet Pre-Merge Security Gate — BLOCK",
		"Bootstrap shadow mode",
		"Target branch advanced since merge-base",
		"Degraded scanners (trivy)",
		"### Summary",
		"### Blocking Findings",
		"### Legacy-Modified Findings",
		"medium → high",
		"### New Inline Suppressions",
		"### Waivers Requiring Attention",
		"### Scanner Execution & Provenance",
		"4 (2 / 1 / 1)",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&#64;admin",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("RenderStepSummary missing expected substring %q\nMarkdown:\n%s", want, md)
		}
	}
}

func TestStepSummaryTruncationAndWriteFile(t *testing.T) {
	var records []model.MatchRecord
	longMsg := strings.Repeat("🔒", 300) // 1200 bytes per finding
	for i := 0; i < 2500; i++ {
		records = append(records, makeSummaryRecord(t, "checkov", fmt.Sprintf("CKV_%04d", i), "infra/main.tf", fmt.Sprintf("res.%d", i), longMsg, model.SeverityHigh, model.ClassNew, true, i+1))
	}

	md := RenderStepSummary(engine.EvaluationReceipt{
		Verdict:       "block",
		ExitCode:      model.ExitRegressions,
		BlockingCount: len(records),
		NewCount:      len(records),
		Records:       records,
	}, AnnotationOptions{})

	if len(md) > SafeStepSummaryMaxBytes {
		t.Fatalf("RenderStepSummary exceeded SafeStepSummaryMaxBytes: %d > %d", len(md), SafeStepSummaryMaxBytes)
	}
	if !utf8.ValidString(md) {
		t.Fatal("RenderStepSummary produced invalid UTF-8 after truncation")
	}
	if !strings.Contains(md, "Truncated:") {
		t.Fatal("expected truncation notice in oversized step summary")
	}

	// WriteStepSummaryFile appends cleanly and rejects directories
	tmpDir := t.TempDir()
	if err := WriteStepSummaryFile(tmpDir, "hello"); err == nil {
		t.Fatal("expected error when writing summary to directory")
	}

	summaryPath := filepath.Join(tmpDir, "step_summary.md")
	if err := WriteStepSummaryFile(summaryPath, "## Part 1"); err != nil {
		t.Fatalf("WriteStepSummaryFile(1) error: %v", err)
	}
	if err := WriteStepSummaryFile(summaryPath, "## Part 2"); err != nil {
		t.Fatalf("WriteStepSummaryFile(2) error: %v", err)
	}
	data, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "## Part 1\n## Part 2\n" {
		t.Fatalf("unexpected appended summary content: %q", string(data))
	}
}
