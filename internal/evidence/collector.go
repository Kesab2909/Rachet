package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

const (
	// EvidenceSchemaVersion is the canonical schema version for monthly evidence reports.
	EvidenceSchemaVersion = "1"

	scopeAttestationText = "Ratchet evidence attests to target-branch Git history, .ratchet.yml policy hashes, baseline.json integrity hashes, and waivers.yml expirations as recorded in Git; it does not replace full CI run-log retention if optional JSON receipt artifacts were not archived."
)

var (
	ErrInvalidEvidenceMonth = errors.New("invalid evidence month (expected YYYY-MM)")
	ErrInvalidOutputDir     = errors.New("invalid evidence output directory")
)

// ExitCodeForError maps evidence collection and bundle errors to deterministic Ratchet exit codes.
func ExitCodeForError(err error) model.ExitCode {
	if err == nil {
		return model.ExitPass
	}
	if errors.Is(err, ErrInvalidEvidenceMonth) ||
		errors.Is(err, ErrInvalidOutputDir) ||
		errors.Is(err, gitctx.ErrInvalidGitRef) ||
		errors.Is(err, gitctx.ErrNotGitRepo) ||
		errors.Is(err, policy.ErrInvalidPolicy) ||
		errors.Is(err, policy.ErrUnknownPolicyVersion) {
		return model.ExitConfigError
	}
	if errors.Is(err, baseline.ErrBaselineIntegrityMismatch) ||
		errors.Is(err, baseline.ErrUnknownBaselineSchema) ||
		errors.Is(err, baseline.ErrInvalidBaseline) ||
		errors.Is(err, baseline.ErrMigrationMapIntegrityMismatch) ||
		errors.Is(err, baseline.ErrInvalidMigrationMap) ||
		errors.Is(err, policy.ErrInvalidWaiver) ||
		errors.Is(err, policy.ErrWaiverLifetimeExceeded) ||
		errors.Is(err, ingest.ErrPathTraversal) ||
		errors.Is(err, ingest.ErrPayloadTooLarge) {
		return model.ExitIntegrityFail
	}
	return model.ExitInternalError
}

// GovernanceCommit records a single target-branch commit touching Ratchet governance files.
type GovernanceCommit struct {
	CommitSHA      string   `json:"commit_sha"`
	CommittedAtUTC string   `json:"committed_at_utc"`
	Author         string   `json:"author"`
	Subject        string   `json:"subject"`
	TouchedFiles   []string `json:"touched_files"`
}

// DebtSummary captures start-of-month vs. end-of-month baseline debt counts and breakdowns.
type DebtSummary struct {
	StartEntryCount int            `json:"start_entry_count"`
	StartTotalCount int            `json:"start_total_count"`
	EndEntryCount   int            `json:"end_entry_count"`
	EndTotalCount   int            `json:"end_total_count"`
	NetTotalDelta   int            `json:"net_total_delta"`
	ByTool          map[string]int `json:"by_tool"`
	BySeverity      map[string]int `json:"by_severity"`
}

// WaiverAuditSummary captures active, expired, and expiring-soon waiver state at month end.
type WaiverAuditSummary struct {
	TotalWaivers      int                   `json:"total_waivers"`
	ActiveCount       int                   `json:"active_count"`
	ExpiredCount      int                   `json:"expired_count"`
	ExpiringSoonCount int                   `json:"expiring_soon_count"`
	Statuses          []policy.WaiverStatus `json:"statuses"`
}

// SOC2ControlAttestation maps Ratchet governance artifacts to SOC 2 Trust Services Criteria.
type SOC2ControlAttestation struct {
	ControlID       string `json:"control_id"`
	Title           string `json:"title"`
	Status          string `json:"status"`
	EvidenceSummary string `json:"evidence_summary"`
}

// EvidenceReport is the tamper-evident, auditor-ready monthly governance packet.
type EvidenceReport struct {
	SchemaVersion          string                   `json:"schema_version"`
	RatchetVersion         string                   `json:"ratchet_version"`
	Month                  string                   `json:"month"`
	PeriodStartUTC         string                   `json:"period_start_utc"`
	PeriodEndUTC           string                   `json:"period_end_utc"`
	TargetRef              string                   `json:"target_ref"`
	SnapshotCommitSHA      string                   `json:"snapshot_commit_sha"`
	StartSnapshotCommitSHA string                   `json:"start_snapshot_commit_sha,omitempty"`
	PolicyHash             string                   `json:"policy_hash"`
	BaselineIntegrityHash  string                   `json:"baseline_integrity_hash,omitempty"`
	WaiversHash            string                   `json:"waivers_hash,omitempty"`
	MigrationMapHash       string                   `json:"migration_map_hash,omitempty"`
	DebtSummary            DebtSummary              `json:"debt_summary"`
	WaiverSummary          WaiverAuditSummary       `json:"waiver_summary"`
	GovernanceCommits      []GovernanceCommit       `json:"governance_commits"`
	SOC2Controls           []SOC2ControlAttestation `json:"soc2_controls"`
	ScopeAttestation       string                   `json:"scope_attestation"`
	EvidenceHash           string                   `json:"evidence_hash"`
}

// BundleFiles records the written artifact paths and SHA-256 digests from WriteEvidenceBundle.
type BundleFiles struct {
	JSONPath      string
	MarkdownPath  string
	ChecksumsPath string
	JSONSHA256    string
	MarkdownSHA   string
}

// ValidateMonth strictly validates YYYY-MM and returns UTC [periodStart, periodEnd) boundaries.
func ValidateMonth(month string) (time.Time, time.Time, error) {
	if len(month) != 7 || month[4] != '-' {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: %q", ErrInvalidEvidenceMonth, month)
	}
	t, err := time.Parse("2006-01", month)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: %q: %v", ErrInvalidEvidenceMonth, month, err)
	}
	start := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	return start, end, nil
}

// CollectMonthlyEvidence inspects target-branch Git history and governance artifacts for month (YYYY-MM).
func CollectMonthlyEvidence(ctx context.Context, repo *gitctx.Repo, targetRef string, month string) (EvidenceReport, error) {
	if repo == nil || repo.Root() == "" {
		return EvidenceReport{}, fmt.Errorf("%w: repository handle is nil", gitctx.ErrNotGitRepo)
	}
	if err := gitctx.ValidateGitRef(targetRef); err != nil {
		return EvidenceReport{}, err
	}
	periodStart, periodEnd, err := ValidateMonth(month)
	if err != nil {
		return EvidenceReport{}, err
	}

	// Verify targetRef resolves in Git.
	if _, err := runGitTrimmed(ctx, repo.Root(), "rev-parse", "--verify", targetRef+"^{commit}"); err != nil {
		return EvidenceReport{}, fmt.Errorf("%w: target ref %q not found: %v", gitctx.ErrInvalidGitRef, targetRef, err)
	}

	snapshotSHA, err := resolveCommitBefore(ctx, repo.Root(), targetRef, periodEnd)
	if err != nil {
		return EvidenceReport{}, err
	}
	startSnapshotSHA, err := resolveCommitBefore(ctx, repo.Root(), targetRef, periodStart)
	if err != nil {
		return EvidenceReport{}, err
	}

	report := EvidenceReport{
		SchemaVersion:          EvidenceSchemaVersion,
		RatchetVersion:         buildinfo.Current().Version,
		Month:                  month,
		PeriodStartUTC:         periodStart.Format(time.RFC3339),
		PeriodEndUTC:           periodEnd.Format(time.RFC3339),
		TargetRef:              targetRef,
		SnapshotCommitSHA:      snapshotSHA,
		StartSnapshotCommitSHA: startSnapshotSHA,
		DebtSummary: DebtSummary{
			ByTool:     map[string]int{},
			BySeverity: map[string]int{},
		},
		WaiverSummary: WaiverAuditSummary{
			Statuses: []policy.WaiverStatus{},
		},
		GovernanceCommits: []GovernanceCommit{},
		ScopeAttestation:  scopeAttestationText,
	}

	var hasPolicy bool
	var parsedPolicy policy.Policy
	var hasBaseline bool

	if snapshotSHA != "" {
		if rawPolicy, found, err := repo.ReadFileAtRef(ctx, snapshotSHA, policy.DefaultPolicyPath, ingest.MaxYAMLBytes); err != nil {
			return EvidenceReport{}, err
		} else if found {
			p, err := policy.ParsePolicy(rawPolicy)
			if err != nil {
				return EvidenceReport{}, err
			}
			ph, err := p.CanonicalHash()
			if err != nil {
				return EvidenceReport{}, err
			}
			report.PolicyHash = ph
			parsedPolicy = p
			hasPolicy = true
		}

		if rawBase, found, err := repo.ReadFileAtRef(ctx, snapshotSHA, gitctx.DefaultBaselinePath, ingest.HardMaxSARIFBytes); err != nil {
			return EvidenceReport{}, err
		} else if found {
			bf, err := baseline.ParseAndVerifyBaseline(rawBase, ingest.HardMaxSARIFBytes)
			if err != nil {
				return EvidenceReport{}, err
			}
			report.BaselineIntegrityHash = bf.IntegrityHash
			report.DebtSummary.EndEntryCount = len(bf.Entries)
			for _, e := range bf.Entries {
				report.DebtSummary.EndTotalCount += e.Count
				report.DebtSummary.ByTool[e.Tool] += e.Count
				report.DebtSummary.BySeverity[e.Severity.String()] += e.Count
			}
			hasBaseline = true
		}

		evalTime := periodEnd.Add(-24 * time.Hour)
		if rawWaivers, found, err := repo.ReadFileAtRef(ctx, snapshotSHA, policy.DefaultWaiversPath, ingest.MaxYAMLBytes); err != nil {
			return EvidenceReport{}, err
		} else if found {
			wf, err := policy.ParseWaivers(rawWaivers, evalTime)
			if err != nil {
				return EvidenceReport{}, err
			}
			wh, err := wf.CanonicalHash()
			if err != nil {
				return EvidenceReport{}, err
			}
			report.WaiversHash = wh

			weval, err := policy.ApplyWaivers(nil, wf, evalTime)
			if err != nil {
				return EvidenceReport{}, err
			}
			statuses := make([]policy.WaiverStatus, len(weval.Statuses))
			copy(statuses, weval.Statuses)
			report.WaiverSummary = WaiverAuditSummary{
				TotalWaivers:      len(statuses),
				ActiveCount:       weval.ActiveCount,
				ExpiredCount:      len(weval.Expired),
				ExpiringSoonCount: len(weval.ExpiringSoon),
				Statuses:          statuses,
			}
		}

		if rawMig, found, err := repo.ReadFileAtRef(ctx, snapshotSHA, baseline.DefaultMigrationMapPath, ingest.MaxYAMLBytes); err != nil {
			return EvidenceReport{}, err
		} else if found {
			mm, err := baseline.ParseAndVerifyMigrationMap(rawMig, ingest.MaxYAMLBytes)
			if err != nil {
				return EvidenceReport{}, err
			}
			report.MigrationMapHash = mm.IntegrityHash
		}
	}

	if startSnapshotSHA != "" {
		if rawStartBase, found, err := repo.ReadFileAtRef(ctx, startSnapshotSHA, gitctx.DefaultBaselinePath, ingest.HardMaxSARIFBytes); err != nil {
			return EvidenceReport{}, err
		} else if found {
			startBF, err := baseline.ParseAndVerifyBaseline(rawStartBase, ingest.HardMaxSARIFBytes)
			if err != nil {
				return EvidenceReport{}, err
			}
			report.DebtSummary.StartEntryCount = len(startBF.Entries)
			for _, e := range startBF.Entries {
				report.DebtSummary.StartTotalCount += e.Count
			}
		}
	}

	report.DebtSummary.NetTotalDelta = report.DebtSummary.EndTotalCount - report.DebtSummary.StartTotalCount

	commits, err := listGovernanceCommits(ctx, repo.Root(), targetRef, periodStart, periodEnd)
	if err != nil {
		return EvidenceReport{}, err
	}
	report.GovernanceCommits = commits

	report.SOC2Controls = buildSOC2Attestations(hasPolicy, parsedPolicy, hasBaseline, report)

	evHash, err := computeEvidenceHash(report)
	if err != nil {
		return EvidenceReport{}, err
	}
	report.EvidenceHash = evHash

	return report, nil
}

// WriteEvidenceBundle writes evidence-<month>.json, evidence-<month>.md, and SHA256SUMS atomically to outDir.
func WriteEvidenceBundle(outDir string, report EvidenceReport) (BundleFiles, error) {
	if _, _, err := ValidateMonth(report.Month); err != nil {
		return BundleFiles{}, err
	}
	cleanOut := strings.TrimSpace(outDir)
	if cleanOut == "" || strings.ContainsRune(cleanOut, '\x00') {
		return BundleFiles{}, fmt.Errorf("%w: empty or null-byte output directory", ErrInvalidOutputDir)
	}
	if info, err := os.Lstat(cleanOut); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return BundleFiles{}, fmt.Errorf("%w: output directory %q must not be a symlink", ErrInvalidOutputDir, cleanOut)
		}
		if !info.IsDir() {
			return BundleFiles{}, fmt.Errorf("%w: output path %q exists and is not a directory", ErrInvalidOutputDir, cleanOut)
		}
	} else if !os.IsNotExist(err) {
		return BundleFiles{}, fmt.Errorf("%w: stat output directory %q: %v", ErrInvalidOutputDir, cleanOut, err)
	}

	if err := os.MkdirAll(cleanOut, 0o755); err != nil {
		return BundleFiles{}, fmt.Errorf("%w: create output directory %q: %v", ErrInvalidOutputDir, cleanOut, err)
	}

	jsonName := fmt.Sprintf("evidence-%s.json", report.Month)
	mdName := fmt.Sprintf("evidence-%s.md", report.Month)

	jsonBytes, err := renderEvidenceJSON(report)
	if err != nil {
		return BundleFiles{}, err
	}
	mdBytes := []byte(renderEvidenceMarkdown(report))

	jsonPath := filepath.Join(cleanOut, jsonName)
	mdPath := filepath.Join(cleanOut, mdName)
	sumsPath := filepath.Join(cleanOut, "SHA256SUMS")

	if err := emit.WriteArtifactFile(jsonPath, jsonBytes); err != nil {
		return BundleFiles{}, err
	}
	if err := emit.WriteArtifactFile(mdPath, mdBytes); err != nil {
		return BundleFiles{}, err
	}

	jsonSum := sha256Hex(jsonBytes)
	mdSum := sha256Hex(mdBytes)
	sumsContent := fmt.Sprintf("%s  %s\n%s  %s\n", jsonSum, jsonName, mdSum, mdName)
	if err := emit.WriteArtifactFile(sumsPath, []byte(sumsContent)); err != nil {
		return BundleFiles{}, err
	}

	return BundleFiles{
		JSONPath:      jsonPath,
		MarkdownPath:  mdPath,
		ChecksumsPath: sumsPath,
		JSONSHA256:    jsonSum,
		MarkdownSHA:   mdSum,
	}, nil
}

func resolveCommitBefore(ctx context.Context, repoRoot, targetRef string, beforeExclusive time.Time) (string, error) {
	beforeStr := beforeExclusive.Add(-time.Second).UTC().Format(time.RFC3339)
	out, err := runGitTrimmed(ctx, repoRoot, "rev-list", "-n", "1", "--before="+beforeStr, targetRef, "--")
	if err != nil {
		return "", fmt.Errorf("%w: rev-list before %s failed: %v", gitctx.ErrGitCommandFailed, beforeStr, err)
	}
	return out, nil
}

func listGovernanceCommits(ctx context.Context, repoRoot, targetRef string, periodStart, periodEnd time.Time) ([]GovernanceCommit, error) {
	afterStr := periodStart.Add(-time.Second).UTC().Format(time.RFC3339)
	beforeStr := periodEnd.Add(-time.Second).UTC().Format(time.RFC3339)

	cmd := exec.CommandContext(ctx, "git",
		"log",
		"--reverse",
		"--format=%H%x09%cI%x09%an%x09%s",
		"--after="+afterStr,
		"--before="+beforeStr,
		targetRef,
		"--",
		".ratchet.yml",
		".github/ratchet",
	)
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: git log failed: %v", gitctx.ErrGitCommandFailed, err)
	}

	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return []GovernanceCommit{}, nil
	}

	lines := strings.Split(trimmed, "\n")
	commits := make([]GovernanceCommit, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) < 4 {
			continue
		}
		sha := strings.TrimSpace(parts[0])
		committedRaw := strings.TrimSpace(parts[1])
		author := ingest.SanitizeString(parts[2], 256)
		subject := ingest.SanitizeString(parts[3], 512)

		ts, err := time.Parse(time.RFC3339, committedRaw)
		if err != nil {
			continue
		}
		tsUTC := ts.UTC()
		if tsUTC.Before(periodStart) || !tsUTC.Before(periodEnd) {
			continue
		}

		touched, err := listTouchedGovernanceFiles(ctx, repoRoot, sha)
		if err != nil {
			return nil, err
		}

		commits = append(commits, GovernanceCommit{
			CommitSHA:      sha,
			CommittedAtUTC: tsUTC.Format(time.RFC3339),
			Author:         author,
			Subject:        subject,
			TouchedFiles:   touched,
		})
	}

	return commits, nil
}

func listTouchedGovernanceFiles(ctx context.Context, repoRoot, commitSHA string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git",
		"diff-tree",
		"--root",
		"--no-commit-id",
		"--name-only",
		"-r",
		"-z",
		commitSHA,
		"--",
		".ratchet.yml",
		".github/ratchet",
	)
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: git diff-tree %s failed: %v", gitctx.ErrGitCommandFailed, commitSHA, err)
	}

	var files []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		clean, err := ingest.SanitizeArtifactPath(string(raw))
		if err != nil {
			return nil, err
		}
		files = append(files, clean)
	}
	slices.Sort(files)
	if files == nil {
		files = []string{}
	}
	return files, nil
}

func runGitTrimmed(ctx context.Context, repoRoot string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func buildSOC2Attestations(hasPolicy bool, p policy.Policy, hasBaseline bool, report EvidenceReport) []SOC2ControlAttestation {
	cc61Status := "not_configured"
	cc61Summary := "No .ratchet.yml policy snapshot found for this period."
	if hasPolicy {
		cc61Status = "evidenced"
		cc61Summary = fmt.Sprintf("Policy %s active (default_mode=%s, suppressions_mode=%s, R001=%t, R004=%t).",
			report.PolicyHash[:12], p.DefaultMode, p.Suppressions.Mode, p.Rules.R001.Enabled, p.Rules.R004.Enabled)
	}

	cc71Status := "not_configured"
	cc71Summary := "No .ratchet.yml policy or baseline.json snapshot found for this period."
	if hasPolicy || hasBaseline {
		cc71Status = "evidenced"
		cc71Summary = fmt.Sprintf("Baseline end debt=%d across %d entries (net delta=%+d); waivers active=%d, expired=%d.",
			report.DebtSummary.EndTotalCount, report.DebtSummary.EndEntryCount, report.DebtSummary.NetTotalDelta,
			report.WaiverSummary.ActiveCount, report.WaiverSummary.ExpiredCount)
	}

	cc81Status := "not_configured"
	cc81Summary := "No target-branch governance artifacts found for this period."
	if hasBaseline || hasPolicy {
		cc81Status = "evidenced"
		cc81Summary = fmt.Sprintf("Target ref %s pinned at %s with %d governance commit(s) recorded in %s.",
			report.TargetRef, shortSHA(report.SnapshotCommitSHA), len(report.GovernanceCommits), report.Month)
	}

	return []SOC2ControlAttestation{
		{
			ControlID:       "CC6.1",
			Title:           "Logical Access, Secret & OIDC Controls",
			Status:          cc61Status,
			EvidenceSummary: cc61Summary,
		},
		{
			ControlID:       "CC7.1",
			Title:           "Configuration & Vulnerability Management",
			Status:          cc71Status,
			EvidenceSummary: cc71Summary,
		},
		{
			ControlID:       "CC8.1",
			Title:           "Change Management & Monotonic Baseline Governance",
			Status:          cc81Status,
			EvidenceSummary: cc81Summary,
		},
	}
}

func computeEvidenceHash(report EvidenceReport) (string, error) {
	copyReport := report
	copyReport.EvidenceHash = ""
	raw, err := model.CanonicalJSON(copyReport)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

func renderEvidenceJSON(report EvidenceReport) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderEvidenceMarkdown(report EvidenceReport) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Ratchet Monthly Governance Evidence — %s\n\n", emit.FormatCodeSpan(report.Month))
	fmt.Fprintf(&b, "- **Target Ref:** %s\n", emit.FormatCodeSpan(report.TargetRef))
	fmt.Fprintf(&b, "- **Period (UTC):** %s to %s\n", emit.FormatCodeSpan(report.PeriodStartUTC), emit.FormatCodeSpan(report.PeriodEndUTC))
	fmt.Fprintf(&b, "- **Snapshot Commit:** %s\n", emit.FormatCodeSpan(orNone(report.SnapshotCommitSHA)))
	fmt.Fprintf(&b, "- **Policy Hash:** %s\n", emit.FormatCodeSpan(orNone(report.PolicyHash)))
	fmt.Fprintf(&b, "- **Baseline Integrity Hash:** %s\n", emit.FormatCodeSpan(orNone(report.BaselineIntegrityHash)))
	fmt.Fprintf(&b, "- **Waivers Hash:** %s\n", emit.FormatCodeSpan(orNone(report.WaiversHash)))
	fmt.Fprintf(&b, "- **Evidence Hash:** %s\n\n", emit.FormatCodeSpan(report.EvidenceHash))

	fmt.Fprintf(&b, "> **Scope Attestation:** %s\n\n", emit.SanitizeMarkdownText(report.ScopeAttestation))

	b.WriteString("## SOC 2 Trust Services Criteria Mapping\n\n")
	b.WriteString("> _Note: Technical mapping for auditor review only; control IDs (`CC6.1`, `CC7.1`, `CC7.2`, `CC8.1`) must be verified with a qualified auditor prior to client compliance use._\n\n")
	b.WriteString("| Control | Title | Status | Evidence Summary |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, c := range report.SOC2Controls {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			emit.FormatCodeSpan(c.ControlID),
			emit.SanitizeTableCell(c.Title, 128),
			emit.SanitizeTableCell(c.Status, 32),
			emit.SanitizeTableCell(c.EvidenceSummary, 256),
		)
	}
	b.WriteString("\n")

	b.WriteString("## Baseline Debt Burn-Down\n\n")
	b.WriteString("| Metric | Count |\n")
	b.WriteString("| --- | ---: |\n")
	fmt.Fprintf(&b, "| Start-of-Month Entries | %d |\n", report.DebtSummary.StartEntryCount)
	fmt.Fprintf(&b, "| Start-of-Month Total Findings | %d |\n", report.DebtSummary.StartTotalCount)
	fmt.Fprintf(&b, "| End-of-Month Entries | %d |\n", report.DebtSummary.EndEntryCount)
	fmt.Fprintf(&b, "| End-of-Month Total Findings | %d |\n", report.DebtSummary.EndTotalCount)
	fmt.Fprintf(&b, "| Net Monthly Debt Delta | %+d |\n\n", report.DebtSummary.NetTotalDelta)

	b.WriteString("## Waiver Register Summary\n\n")
	b.WriteString("| Metric | Count |\n")
	b.WriteString("| --- | ---: |\n")
	fmt.Fprintf(&b, "| Total Waivers | %d |\n", report.WaiverSummary.TotalWaivers)
	fmt.Fprintf(&b, "| Active Waivers | %d |\n", report.WaiverSummary.ActiveCount)
	fmt.Fprintf(&b, "| Expired Waivers | %d |\n", report.WaiverSummary.ExpiredCount)
	fmt.Fprintf(&b, "| Expiring Soon (<=14d) | %d |\n\n", report.WaiverSummary.ExpiringSoonCount)

	b.WriteString("## Target-Branch Governance Commit Trail\n\n")
	if len(report.GovernanceCommits) == 0 {
		b.WriteString("_No target-branch governance commits recorded in this month._\n")
	} else {
		b.WriteString("| Commit | Timestamp (UTC) | Author | Subject | Files |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, gc := range report.GovernanceCommits {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				emit.FormatCodeSpan(shortSHA(gc.CommitSHA)),
				emit.FormatCodeSpan(gc.CommittedAtUTC),
				emit.SanitizeTableCell(gc.Author, 64),
				emit.SanitizeTableCell(gc.Subject, 160),
				emit.SanitizeTableCell(strings.Join(gc.TouchedFiles, ", "), 160),
			)
		}
	}

	return b.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return orNone(sha)
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}
