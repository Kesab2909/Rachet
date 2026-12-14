package emit

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/model"
)

const (
	// MaxErrorAnnotationsPerStep is GitHub Actions' per-step error annotation limit.
	MaxErrorAnnotationsPerStep = 10
	// MaxWarningAnnotationsPerStep is GitHub Actions' per-step warning annotation limit.
	MaxWarningAnnotationsPerStep = 10
	// SafeStepSummaryMaxBytes leaves 1 KiB headroom below GitHub's 1 MiB step summary cap.
	SafeStepSummaryMaxBytes = GitHubStepSummaryMaxBytes - 1024
)

// AnnotationOptions configures annotation caps and optional rule remediation hints.
type AnnotationOptions struct {
	MaxErrors   int
	MaxWarnings int
	FixHints    map[string]string
}

// AnnotationSummary reports emitted workflow-command lines and omission counts.
type AnnotationSummary struct {
	Lines           []string
	EmittedErrors   int
	EmittedWarnings int
	OmittedCount    int
}

type annotationCandidate struct {
	level      string
	tool       string
	ruleID     string
	primaryKey model.PrimaryKey
	file       string
	line       int
	col        int
	severity   model.Severity
	message    string
}

var defaultFixHints = map[string]string{
	"R001":          "Bind GitHub OIDC trust policy to numeric repository_id/repository_owner_id and set role-session-name.",
	"R004":          "Restrict job permissions to read-only or add an approved containment action step.",
	"unpinned-uses": "Pin GitHub Action references to a full 40-character commit SHA.",
}

// RenderAnnotations builds severity-ranked, command-injection-safe GitHub Actions annotations.
func RenderAnnotations(receipt engine.EvaluationReceipt, opts AnnotationOptions) AnnotationSummary {
	maxErrors := opts.MaxErrors
	if maxErrors <= 0 {
		maxErrors = MaxErrorAnnotationsPerStep
	}
	maxWarnings := opts.MaxWarnings
	if maxWarnings <= 0 {
		maxWarnings = MaxWarningAnnotationsPerStep
	}

	var errCandidates []annotationCandidate
	var warnCandidates []annotationCandidate

	for _, rec := range receipt.Records {
		hint := lookupFixHint(rec.Finding.RuleID, opts.FixHints)
		msg := fmt.Sprintf("[%s] %s", rec.Classification, rec.Finding.Message)
		if hint != "" {
			msg += " — Hint: " + hint
		}

		cand := annotationCandidate{
			tool:       rec.Finding.Tool,
			ruleID:     rec.Finding.RuleID,
			primaryKey: rec.Finding.PrimaryKey,
			file:       rec.Finding.File,
			line:       rec.Finding.Span.StartLine,
			col:        rec.Finding.Span.StartCol,
			severity:   rec.Finding.Severity,
			message:    msg,
		}

		if rec.Blocking {
			cand.level = "error"
			errCandidates = append(errCandidates, cand)
		} else if rec.Classification == model.ClassNew || rec.Classification == model.ClassLegacyModified {
			cand.level = "warning"
			warnCandidates = append(warnCandidates, cand)
		}
	}

	if receipt.SuppressionAudit != nil && receipt.SuppressionAudit.NewCount > 0 {
		for _, sf := range receipt.SuppressionAudit.Added {
			warnCandidates = append(warnCandidates, annotationCandidate{
				level:      "warning",
				tool:       sf.Tool,
				ruleID:     string(sf.Kind),
				primaryKey: model.PrimaryKey(fmt.Sprintf("%s|%s|%s|%d", sf.Tool, sf.Kind, sf.File, sf.Line)),
				file:       sf.File,
				line:       sf.Line,
				severity:   model.SeverityMedium,
				message:    "New inline suppression added: " + sf.Directive,
			})
		}
	}

	slices.SortFunc(errCandidates, compareAnnotationCandidates)
	slices.SortFunc(warnCandidates, compareAnnotationCandidates)

	emittedErrors := min(len(errCandidates), maxErrors)
	emittedWarnings := min(len(warnCandidates), maxWarnings)
	omitted := (len(errCandidates) - emittedErrors) + (len(warnCandidates) - emittedWarnings)

	lines := make([]string, 0, emittedErrors+emittedWarnings+1)
	for i := 0; i < emittedErrors; i++ {
		c := errCandidates[i]
		lines = append(lines, FormatAnnotationLine(
			"error",
			c.file,
			c.line,
			c.col,
			fmt.Sprintf("Ratchet [%s/%s]", c.tool, c.ruleID),
			c.message,
		))
	}
	for i := 0; i < emittedWarnings; i++ {
		c := warnCandidates[i]
		lines = append(lines, FormatAnnotationLine(
			"warning",
			c.file,
			c.line,
			c.col,
			fmt.Sprintf("Ratchet [%s/%s]", c.tool, c.ruleID),
			c.message,
		))
	}

	if omitted > 0 {
		lines = append(lines, FormatAnnotationLine(
			"notice",
			"",
			0,
			0,
			"Ratchet Summary",
			fmt.Sprintf("%d additional finding(s) omitted from inline annotations; see $GITHUB_STEP_SUMMARY for full details.", omitted),
		))
	}

	return AnnotationSummary{
		Lines:           lines,
		EmittedErrors:   emittedErrors,
		EmittedWarnings: emittedWarnings,
		OmittedCount:    omitted,
	}
}

// WriteAnnotations writes rendered annotation lines terminated by '\n' to w.
func WriteAnnotations(w io.Writer, receipt engine.EvaluationReceipt, opts AnnotationOptions) (AnnotationSummary, error) {
	summary := RenderAnnotations(receipt, opts)
	if w == nil {
		return summary, nil
	}
	for _, line := range summary.Lines {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

// RenderStepSummary renders a sanitized, bounded GitHub-Flavored Markdown report for $GITHUB_STEP_SUMMARY.
func RenderStepSummary(receipt engine.EvaluationReceipt, opts AnnotationOptions) string {
	var b strings.Builder

	verdictLabel := "PASS"
	if strings.EqualFold(receipt.Verdict, "block") || receipt.ExitCode != model.ExitPass {
		verdictLabel = "BLOCK"
	}
	fmt.Fprintf(&b, "## Ratchet Pre-Merge Security Gate — %s\n\n", verdictLabel)

	modeLabel := "configured"
	if receipt.BootstrapMode {
		modeLabel = "bootstrap-shadow"
	}
	shortHash := receipt.DecisionHash
	if len(shortHash) > 16 {
		shortHash = shortHash[:16]
	}
	if receipt.DecisionHash != "" {
		fmt.Fprintf(&b, "**Mode:** %s | **Exit Code:** %d | **Decision Hash:** %s (%s)\n\n",
			FormatCodeSpan(modeLabel),
			receipt.ExitCode.Int(),
			FormatCodeSpan(shortHash),
			FormatCodeSpan(receipt.DecisionHash),
		)
	} else {
		fmt.Fprintf(&b, "**Mode:** %s | **Exit Code:** %d\n\n", FormatCodeSpan(modeLabel), receipt.ExitCode.Int())
	}

	if receipt.BootstrapMode {
		b.WriteString("> **Note:** Bootstrap shadow mode is active because no baseline history exists on the target branch.\n\n")
	}
	if receipt.BaseAheadWarning {
		b.WriteString("> **Note:** Target branch advanced since merge-base; rebase to pick up latest baseline/policy updates.\n\n")
	}

	var degradedTools []string
	for tool, st := range receipt.ToolStatuses {
		if st == model.ScannerDegraded {
			degradedTools = append(degradedTools, tool)
		}
	}
	slices.Sort(degradedTools)
	if len(degradedTools) > 0 {
		fmt.Fprintf(&b, "> **Note:** Degraded scanners (%s): zero baseline debt for these tools was marked resolved.\n\n",
			SanitizeMarkdownText(strings.Join(degradedTools, ", ")))
	}
	if len(receipt.ExpiringWaivers) > 0 {
		fmt.Fprintf(&b, "> **Note:** %d active waiver(s) are expiring within 14 days.\n\n", len(receipt.ExpiringWaivers))
	}

	// Summary table
	totalResolved := receipt.FixedCount + receipt.RemovedCount + receipt.ExcludedCount
	suppNew := 0
	if receipt.SuppressionAudit != nil {
		suppNew = receipt.SuppressionAudit.NewCount
	}

	b.WriteString("### Summary\n\n")
	b.WriteString("| Metric | Count |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(&b, "| Blocking Regressions | %d |\n", receipt.BlockingCount)
	fmt.Fprintf(&b, "| Non-Blocking New | %d |\n", max(0, receipt.NewCount-countBlockingNew(receipt.Records)))
	fmt.Fprintf(&b, "| Legacy-Modified | %d |\n", receipt.LegacyModifiedCount)
	fmt.Fprintf(&b, "| Legacy Baselined | %d |\n", receipt.LegacyCount)
	fmt.Fprintf(&b, "| Waived | %d |\n", receipt.WaivedCount)
	fmt.Fprintf(&b, "| Expired Waiver Hits | %d |\n", receipt.ExpiredWaiverHits)
	fmt.Fprintf(&b, "| Resolved Debt (Fixed / Removed / Excluded) | %d (%d / %d / %d) |\n",
		totalResolved, receipt.FixedCount, receipt.RemovedCount, receipt.ExcludedCount)
	if receipt.InformationalResolvedCount > 0 {
		fmt.Fprintf(&b, "| Informational Resolved Candidates (changed scope) | %d |\n", receipt.InformationalResolvedCount)
	}
	fmt.Fprintf(&b, "| New Inline Suppressions | %d |\n\n", suppNew)

	// Blocking Findings table
	var blockingRecords []model.MatchRecord
	var legacyModRecords []model.MatchRecord
	for _, rec := range receipt.Records {
		if rec.Blocking {
			blockingRecords = append(blockingRecords, rec)
		}
		if rec.Classification == model.ClassLegacyModified {
			legacyModRecords = append(legacyModRecords, rec)
		}
	}

	if len(blockingRecords) > 0 {
		b.WriteString("### Blocking Findings\n\n")
		b.WriteString("| Severity | Tool | Rule | Location | Anchor | Message & Fix Hint |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, rec := range blockingRecords {
			loc := fmt.Sprintf("%s:%d", rec.Finding.File, rec.Finding.Span.StartLine)
			msg := rec.Finding.Message
			if hint := lookupFixHint(rec.Finding.RuleID, opts.FixHints); hint != "" {
				msg += " (" + hint + ")"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				SanitizeTableCell(rec.Finding.Severity.String(), 32),
				SanitizeTableCell(rec.Finding.Tool, 64),
				FormatCodeSpan(rec.Finding.RuleID),
				FormatCodeSpan(loc),
				FormatCodeSpan(rec.Finding.Anchor),
				SanitizeTableCell(msg, 512),
			)
		}
		b.WriteString("\n")
	}

	// Legacy-Modified Findings table
	if len(legacyModRecords) > 0 {
		b.WriteString("### Legacy-Modified Findings\n\n")
		b.WriteString("| Tool | Rule | Location | Severity Change | Escalated | Message |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, rec := range legacyModRecords {
			baseSev := "-"
			if rec.BaselineEntry != nil && rec.BaselineEntry.Severity.IsValid() {
				baseSev = rec.BaselineEntry.Severity.String()
			}
			sevChange := fmt.Sprintf("%s → %s", baseSev, rec.Finding.Severity.String())
			loc := fmt.Sprintf("%s:%d", rec.Finding.File, rec.Finding.Span.StartLine)
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %t | %s |\n",
				SanitizeTableCell(rec.Finding.Tool, 64),
				FormatCodeSpan(rec.Finding.RuleID),
				FormatCodeSpan(loc),
				SanitizeTableCell(sevChange, 64),
				rec.SeverityEscalated,
				SanitizeTableCell(rec.Finding.Message, 512),
			)
		}
		b.WriteString("\n")
	}

	// New Inline Suppressions table
	if receipt.SuppressionAudit != nil && len(receipt.SuppressionAudit.Added) > 0 {
		b.WriteString("### New Inline Suppressions\n\n")
		b.WriteString("| Tool | Kind | Location | Directive |\n")
		b.WriteString("| --- | --- | --- | --- |\n")
		for _, sf := range receipt.SuppressionAudit.Added {
			loc := fmt.Sprintf("%s:%d", sf.File, sf.Line)
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				SanitizeTableCell(sf.Tool, 64),
				SanitizeTableCell(string(sf.Kind), 64),
				FormatCodeSpan(loc),
				FormatCodeSpan(sf.Directive),
			)
		}
		b.WriteString("\n")
	}

	// Waivers Requiring Attention
	if len(receipt.ExpiringWaivers) > 0 || receipt.ExpiredWaiverHits > 0 {
		b.WriteString("### Waivers Requiring Attention\n\n")
		b.WriteString("| Status | Ticket | Owner | Primary Key | Expires On |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, ws := range receipt.ExpiringWaivers {
			statusLabel := fmt.Sprintf("expiring (%dd)", ws.DaysRemaining)
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				SanitizeTableCell(statusLabel, 32),
				FormatCodeSpan(ws.Waiver.Ticket),
				SanitizeTableCell(ws.Waiver.Owner, 64),
				FormatCodeSpan(ws.Waiver.PrimaryKey.String()),
				SanitizeTableCell(ws.Waiver.ExpiresOn, 32),
			)
		}
		if receipt.ExpiredWaiverHits > 0 {
			fmt.Fprintf(&b, "| expired-hit | - | - | %d finding(s) matched expired waivers | - |\n", receipt.ExpiredWaiverHits)
		}
		b.WriteString("\n")
	}

	// Scanner Execution & Provenance table
	if len(receipt.ToolStatuses) > 0 {
		tools := make([]string, 0, len(receipt.ToolStatuses))
		for t := range receipt.ToolStatuses {
			tools = append(tools, t)
		}
		slices.Sort(tools)

		b.WriteString("### Scanner Execution & Provenance\n\n")
		b.WriteString("| Tool | Status | Version | Duration (ms) |\n")
		b.WriteString("| --- | --- | --- | --- |\n")
		for _, tool := range tools {
			ver := receipt.ScannerVersions[tool]
			if ver == "" {
				ver = "-"
			}
			dur := "-"
			if d, ok := receipt.DurationsMS[tool]; ok {
				dur = fmt.Sprintf("%d", d)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				SanitizeTableCell(tool, 64),
				SanitizeTableCell(receipt.ToolStatuses[tool].String(), 32),
				FormatCodeSpan(ver),
				dur,
			)
		}
		b.WriteString("\n")
	}

	const truncNotice = "\n\n> **Truncated:** Full details exceeded step summary size limit; inspect the JSON receipt artifact for complete records.\n"
	return TruncateMarkdownWithNotice(b.String(), SafeStepSummaryMaxBytes, truncNotice)
}

// WriteStepSummaryFile safely appends markdown to path (e.g., $GITHUB_STEP_SUMMARY).
func WriteStepSummaryFile(filePath string, markdown string) error {
	if strings.TrimSpace(filePath) == "" {
		return fmt.Errorf("step summary path must not be empty")
	}
	if info, err := os.Stat(filePath); err == nil && info.IsDir() {
		return fmt.Errorf("step summary path %q is a directory", filePath)
	}

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	content := markdown
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if _, err := io.WriteString(f, content); err != nil {
		return err
	}
	return nil
}

func compareAnnotationCandidates(a, b annotationCandidate) int {
	if c := cmp.Compare(b.severity.Rank(), a.severity.Rank()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.primaryKey, b.primaryKey); c != 0 {
		return c
	}
	return cmp.Compare(a.line, b.line)
}

func lookupFixHint(ruleID string, custom map[string]string) string {
	if custom != nil {
		if h, ok := custom[ruleID]; ok && h != "" {
			return h
		}
	}
	if h, ok := defaultFixHints[ruleID]; ok {
		return h
	}
	return "Review finding and remediate or document a time-bounded waiver."
}

func countBlockingNew(records []model.MatchRecord) int {
	n := 0
	for _, r := range records {
		if r.Blocking && r.Classification == model.ClassNew {
			n++
		}
	}
	return n
}
