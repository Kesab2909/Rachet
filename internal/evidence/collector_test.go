package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGitEnv(t, dir, nil, "init", "-b", "main")
	runGitEnv(t, dir, nil, "config", "user.name", "Ratchet Test")
	runGitEnv(t, dir, nil, "config", "user.email", "ratchet@example.com")
	return dir
}

func runGitEnv(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func commitAtDate(t *testing.T, dir, dateRFC3339, msg string, files map[string][]byte) string {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		runGitEnv(t, dir, nil, "add", rel)
	}
	env := []string{
		"GIT_AUTHOR_DATE=" + dateRFC3339,
		"GIT_COMMITTER_DATE=" + dateRFC3339,
	}
	runGitEnv(t, dir, env, "commit", "-m", msg)
	return runGitEnv(t, dir, nil, "rev-parse", "HEAD")
}

func mustBuildBaselineBytes(t *testing.T, count int) []byte {
	t.Helper()
	pk, err := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]")
	if err != nil {
		t.Fatalf("NewPrimaryKey: %v", err)
	}
	entry := model.BaselineEntry{
		PrimaryKey: pk,
		Tool:       "zizmor",
		RuleID:     "unpinned-uses",
		File:       ".github/workflows/ci.yml",
		Anchor:     "jobs.build.steps[actions/checkout]",
		DetailHash: model.ComputeDetailHash("uses: actions/checkout@v3"),
		Count:      count,
		Severity:   model.SeverityHigh,
		FirstSeen:  "2026-11-15T00:00:00Z",
	}
	bf, err := baseline.BuildBaseline("1.0.0-test", map[string]string{"zizmor": "1.0.0"}, []model.BaselineEntry{entry})
	if err != nil {
		t.Fatalf("BuildBaseline: %v", err)
	}
	raw, err := baseline.MarshalBaseline(bf)
	if err != nil {
		t.Fatalf("MarshalBaseline: %v", err)
	}
	return raw
}

func TestCollectMonthlyEvidenceTwoMonthLifecycleAndBundle(t *testing.T) {
	dir := initTestGitRepo(t)

	policyShadow := []byte("version: 2\ndefault_mode: shadow\nfail_on: high\nscope: changed\n")
	policyEnforce := []byte("version: 2\ndefault_mode: enforce\nfail_on: high\nscope: changed\n")
	waiversYAML := []byte(`version: 1
waivers:
  - primary_key: "zizmor|unpinned-uses|.github/workflows/ci.yml|jobs.build.steps[actions/checkout]"
    count: 1
    owner: "@security-team"
    ticket: "SEC-101"
    reason: "active waiver"
    issued_on: "2026-12-05"
    expires_on: "2027-01-15"
  - primary_key: "checkov|CKV_AWS_1|infra/main.tf|aws_s3_bucket.logs"
    count: 1
    owner: "@infra-team"
    ticket: "SEC-102"
    reason: "expired waiver"
    issued_on: "2026-11-01"
    expires_on: "2026-12-10"
`)

	// 2026-11 commits
	commitAtDate(t, dir, "2026-11-15T10:00:00Z", "init policy and baseline", map[string][]byte{
		".ratchet.yml":                  policyShadow,
		".github/ratchet/baseline.json": mustBuildBaselineBytes(t, 5),
	})

	// 2026-12 governance commits (3 commits)
	commitAtDate(t, dir, "2026-12-02T12:00:00Z", "tighten baseline debt", map[string][]byte{
		".github/ratchet/baseline.json": mustBuildBaselineBytes(t, 2),
	})
	commitAtDate(t, dir, "2026-12-05T14:00:00Z", "add waivers", map[string][]byte{
		".github/ratchet/waivers.yml": waiversYAML,
	})
	commitAtDate(t, dir, "2026-12-20T16:00:00Z", "promote policy to enforce", map[string][]byte{
		".ratchet.yml": policyEnforce,
	})

	repo, err := gitctx.OpenRepo(dir)
	if err != nil {
		t.Fatalf("OpenRepo: %v", err)
	}

	ctx := context.Background()
	report, err := CollectMonthlyEvidence(ctx, repo, "main", "2026-12")
	if err != nil {
		t.Fatalf("CollectMonthlyEvidence(2026-12) error: %v", err)
	}

	if report.DebtSummary.StartTotalCount != 5 {
		t.Errorf("StartTotalCount = %d, want 5", report.DebtSummary.StartTotalCount)
	}
	if report.DebtSummary.EndTotalCount != 2 {
		t.Errorf("EndTotalCount = %d, want 2", report.DebtSummary.EndTotalCount)
	}
	if report.DebtSummary.NetTotalDelta != -3 {
		t.Errorf("NetTotalDelta = %d, want -3", report.DebtSummary.NetTotalDelta)
	}
	if len(report.GovernanceCommits) != 3 {
		t.Errorf("len(GovernanceCommits) = %d, want 3", len(report.GovernanceCommits))
	}
	if report.WaiverSummary.ActiveCount != 1 || report.WaiverSummary.ExpiredCount != 1 {
		t.Errorf("WaiverSummary = %+v, want ActiveCount=1 ExpiredCount=1", report.WaiverSummary)
	}
	if len(report.SOC2Controls) != 3 {
		t.Fatalf("len(SOC2Controls) = %d, want 3", len(report.SOC2Controls))
	}
	seenCtrl := map[string]bool{}
	for _, c := range report.SOC2Controls {
		seenCtrl[c.ControlID] = true
		if c.Status != "evidenced" {
			t.Errorf("control %s status = %q, want evidenced", c.ControlID, c.Status)
		}
	}
	for _, wantID := range []string{"CC6.1", "CC7.1", "CC8.1"} {
		if !seenCtrl[wantID] {
			t.Errorf("missing SOC2 control %s", wantID)
		}
	}

	outDir := filepath.Join(t.TempDir(), "evidence-out")
	bundle, err := WriteEvidenceBundle(outDir, report)
	if err != nil {
		t.Fatalf("WriteEvidenceBundle error: %v", err)
	}

	jsonData, err := os.ReadFile(bundle.JSONPath)
	if err != nil {
		t.Fatalf("read JSON bundle: %v", err)
	}
	mdData, err := os.ReadFile(bundle.MarkdownPath)
	if err != nil {
		t.Fatalf("read MD bundle: %v", err)
	}
	sumsData, err := os.ReadFile(bundle.ChecksumsPath)
	if err != nil {
		t.Fatalf("read SHA256SUMS: %v", err)
	}

	jSum := sha256.Sum256(jsonData)
	mSum := sha256.Sum256(mdData)
	wantSums := hex.EncodeToString(jSum[:]) + "  evidence-2026-12.json\n" + hex.EncodeToString(mSum[:]) + "  evidence-2026-12.md\n"
	if string(sumsData) != wantSums {
		t.Fatalf("SHA256SUMS mismatch:\ngot:\n%s\nwant:\n%s", string(sumsData), wantSums)
	}

	// Zero governance commits in subsequent month (2027-01) produces valid non-null JSON array.
	janReport, err := CollectMonthlyEvidence(ctx, repo, "main", "2027-01")
	if err != nil {
		t.Fatalf("CollectMonthlyEvidence(2027-01) error: %v", err)
	}
	if janReport.GovernanceCommits == nil || len(janReport.GovernanceCommits) != 0 {
		t.Fatalf("expected non-nil empty GovernanceCommits for 2027-01, got %#v", janReport.GovernanceCommits)
	}
	janRaw, err := json.Marshal(janReport)
	if err != nil {
		t.Fatalf("marshal janReport: %v", err)
	}
	if !strings.Contains(string(janRaw), `"governance_commits":[]`) {
		t.Fatalf("expected non-null [] for governance_commits in JSON, got %s", string(janRaw))
	}
}

func TestCollectMonthlyEvidenceValidationAndTamperFailClosed(t *testing.T) {
	dir := initTestGitRepo(t)
	commitAtDate(t, dir, "2026-12-01T00:00:00Z", "tampered baseline", map[string][]byte{
		".ratchet.yml":                  []byte("version: 2\ndefault_mode: shadow\n"),
		".github/ratchet/baseline.json": []byte(`{"schema_version":"2","ratchet_version":"1.0.0","scanner_versions":{},"entry_count":99,"integrity_hash":"0000000000000000000000000000000000000000000000000000000000000000","entries":[]}`),
	})

	repo, err := gitctx.OpenRepo(dir)
	if err != nil {
		t.Fatalf("OpenRepo: %v", err)
	}

	ctx := context.Background()
	for _, badMonth := range []string{"2026-13", "2026-00", "2026/12", "dec-2026", ""} {
		_, err := CollectMonthlyEvidence(ctx, repo, "main", badMonth)
		if !errors.Is(err, ErrInvalidEvidenceMonth) {
			t.Errorf("month %q: err = %v, want ErrInvalidEvidenceMonth", badMonth, err)
		}
		if code := ExitCodeForError(err); code != model.ExitConfigError {
			t.Errorf("month %q: ExitCodeForError = %v, want ExitConfigError(4)", badMonth, code)
		}
	}

	_, refErr := CollectMonthlyEvidence(ctx, repo, "--evil", "2026-12")
	if !errors.Is(refErr, gitctx.ErrInvalidGitRef) || ExitCodeForError(refErr) != model.ExitConfigError {
		t.Fatalf("invalid targetRef err = %v (code=%v), want ErrInvalidGitRef / ExitConfigError", refErr, ExitCodeForError(refErr))
	}

	_, tamperErr := CollectMonthlyEvidence(ctx, repo, "main", "2026-12")
	if tamperErr == nil || ExitCodeForError(tamperErr) != model.ExitIntegrityFail {
		t.Fatalf("tampered baseline err = %v (code=%v), want ExitIntegrityFail(2)", tamperErr, ExitCodeForError(tamperErr))
	}
}
