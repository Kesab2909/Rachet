package engine

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/match"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

// ToolRunInput captures the execution status, version, and findings of a single scanner.
type ToolRunInput struct {
	Tool        string
	Status      model.ScannerStatus
	Version     string
	Findings    []model.Finding
	ErrorDetail string
}

// ResolvedDebtRecord describes a baseline debt item resolved under scope: full.
type ResolvedDebtRecord struct {
	Entry        model.BaselineEntry   `json:"entry"`
	Count        int                   `json:"count"`
	Disposition  model.DebtDisposition `json:"disposition"`
	WasRenamed   bool                  `json:"was_renamed,omitempty"`
	OriginalFile string                `json:"original_file,omitempty"`
}

// EvaluationInput contains all pure, deterministic inputs required to evaluate a Ratchet gate decision.
type EvaluationInput struct {
	NowUTC             time.Time
	Scope              model.Scope
	GitContext         gitctx.Context
	Bootstrap          gitctx.BootstrapStatus
	Policy             policy.Policy
	TargetBaseline     *baseline.BaselineFile
	MergeBaseBaseline  *baseline.BaselineFile
	PRBaseline         *baseline.BaselineFile
	TargetMigrationMap *baseline.MigrationMapFile
	TargetWaivers      *policy.WaiversFile
	RenameMap          gitctx.RenameMap
	HeadFiles          map[string]bool
	ScannedRoots       []string
	ToolRuns           []ToolRunInput
	SuppressionAudit   *policy.SuppressionAuditResult

	// Non-hashed run metadata (explicitly excluded from decision_hash).
	RunURL      string
	DurationsMS map[string]int64
}

// EvaluationReceipt is the complete, auditable outcome of a Ratchet evaluation.
type EvaluationReceipt struct {
	ExitCode                   model.ExitCode                 `json:"exit_code"`
	Verdict                    string                         `json:"verdict"`
	NewCount                   int                            `json:"new_count"`
	BlockingCount              int                            `json:"blocking_count"`
	LegacyCount                int                            `json:"legacy_count"`
	LegacyModifiedCount        int                            `json:"legacy_modified_count"`
	WaivedCount                int                            `json:"waived_count"`
	ExpiredWaiverHits          int                            `json:"expired_waiver_hits"`
	FixedCount                 int                            `json:"fixed_count"`
	RemovedCount               int                            `json:"removed_count"`
	ExcludedCount              int                            `json:"excluded_count"`
	ExcludedFindingCount       int                            `json:"excluded_finding_count"`
	InformationalResolvedCount int                            `json:"informational_resolved_count"`
	Records                    []model.MatchRecord            `json:"records"`
	ResolvedDebt               []ResolvedDebtRecord           `json:"resolved_debt"`
	ToolStatuses               map[string]model.ScannerStatus `json:"tool_statuses"`
	ScannerVersions            map[string]string              `json:"scanner_versions"`
	ExpiringWaivers            []policy.WaiverStatus          `json:"expiring_waivers,omitempty"`
	SuppressionAudit           *policy.SuppressionAuditResult `json:"suppression_audit,omitempty"`
	DecisionHash               string                         `json:"decision_hash"`
	BootstrapMode              bool                           `json:"bootstrap_mode"`
	BaseAheadWarning           bool                           `json:"base_ahead_warning"`
	RunURL                     string                         `json:"run_url,omitempty"`
	EvaluatedAtUTC             string                         `json:"evaluated_at_utc"`
	DurationsMS                map[string]int64               `json:"durations_ms,omitempty"`
}

// Evaluate executes Ratchet's deterministic set-algebra decision engine enforcing all 9 invariants.
func Evaluate(in EvaluationInput) (EvaluationReceipt, error) {
	now := in.NowUTC.UTC()
	if now.IsZero() {
		now = time.Unix(0, 0).UTC()
	}

	receipt := EvaluationReceipt{
		ToolStatuses:     make(map[string]model.ScannerStatus),
		ScannerVersions:  make(map[string]string),
		BaseAheadWarning: in.GitContext.BaseAheadOfMergeBase,
		RunURL:           in.RunURL,
		EvaluatedAtUTC:   now.Format(time.RFC3339),
		DurationsMS:      copyDurations(in.DurationsMS),
	}

	policyHash, err := in.Policy.CanonicalHash()
	if err != nil {
		receipt.ExitCode = model.ExitConfigError
		receipt.Verdict = "block"
		return receipt, err
	}

	// Invariant 9: Anti-deletion guard.
	if in.Bootstrap.State == gitctx.BaselineStateDeleted {
		receipt.ExitCode = model.ExitIntegrityFail
		receipt.Verdict = "block"
		return receipt, fmt.Errorf("%w: %s", gitctx.ErrBaselineDeleted, in.Bootstrap.Reason)
	}

	effectiveScope := in.Scope
	if effectiveScope == "" {
		effectiveScope = in.Policy.Scope
	}
	if !effectiveScope.IsValid() {
		receipt.ExitCode = model.ExitConfigError
		receipt.Verdict = "block"
		return receipt, fmt.Errorf("invalid effective scope %q", effectiveScope)
	}

	bootstrapMode := in.Bootstrap.State == gitctx.BaselineStateBootstrap
	receipt.BootstrapMode = bootstrapMode

	// Invariant 4: Mode-aware fail-closed scanner integrity.
	runByTool := make(map[string]ToolRunInput, len(in.ToolRuns))
	allToolsMap := make(map[string]bool, len(in.Policy.Tools)+len(in.ToolRuns))

	for toolName := range in.Policy.Tools {
		norm := strings.ToLower(strings.TrimSpace(toolName))
		if norm != "" {
			allToolsMap[norm] = true
		}
	}
	for _, tr := range in.ToolRuns {
		norm := strings.ToLower(strings.TrimSpace(tr.Tool))
		if norm == "" {
			receipt.ExitCode = model.ExitScannerError
			receipt.Verdict = "block"
			return receipt, fmt.Errorf("tool run missing tool name")
		}
		if !tr.Status.IsValid() {
			receipt.ExitCode = model.ExitScannerError
			receipt.Verdict = "block"
			return receipt, fmt.Errorf("tool %q has invalid scanner status %q", norm, tr.Status)
		}
		runByTool[norm] = tr
		allToolsMap[norm] = true
	}

	allTools := make([]string, 0, len(allToolsMap))
	for t := range allToolsMap {
		allTools = append(allTools, t)
	}
	slices.Sort(allTools)

	toolsOK := make(map[string]bool, len(allTools))
	effectiveToolModes := make(map[string]model.Mode, len(allTools))
	var activeFindings []model.Finding

	for _, tool := range allTools {
		effMode, _ := in.Policy.EffectiveToolMode(tool, now)
		if bootstrapMode {
			effMode = model.ModeShadow
		}
		effectiveToolModes[tool] = effMode

		run, hasRun := runByTool[tool]
		if !hasRun || run.Status != model.ScannerOK {
			if effMode == model.ModeEnforce {
				detail := "missing scanner output"
				if hasRun && run.ErrorDetail != "" {
					detail = run.ErrorDetail
				} else if hasRun {
					detail = fmt.Sprintf("scanner status %s", run.Status)
				}
				receipt.ToolStatuses[tool] = model.ScannerFailed
				receipt.ExitCode = model.ExitScannerError
				receipt.Verdict = "block"
				return receipt, fmt.Errorf("enforce-mode tool %q failed: %s", tool, detail)
			}
			receipt.ToolStatuses[tool] = model.ScannerDegraded
			continue
		}

		receipt.ToolStatuses[tool] = model.ScannerOK
		toolsOK[tool] = true
		if run.Version != "" {
			receipt.ScannerVersions[tool] = run.Version
		}

		for _, f := range run.Findings {
			if in.Policy.IsExcluded(f.File) {
				receipt.ExcludedFindingCount++
				continue
			}
			activeFindings = append(activeFindings, f)
		}
	}

	// Invariants 1, 3, 5: Remap target baseline entries and run 3-pass matching.
	var remappedBaseline []gitctx.RemappedBaselineEntry
	baselineIntegrityHash := ""
	if in.TargetBaseline != nil {
		if err := in.TargetBaseline.Verify(); err != nil {
			receipt.ExitCode = model.ExitIntegrityFail
			receipt.Verdict = "block"
			return receipt, fmt.Errorf("target baseline verification failed: %w", err)
		}
		baselineIntegrityHash = in.TargetBaseline.IntegrityHash
		remapped, err := in.RenameMap.RemapBaselineEntries(in.TargetBaseline.Entries)
		if err != nil {
			receipt.ExitCode = model.ExitIntegrityFail
			receipt.Verdict = "block"
			return receipt, err
		}
		remappedBaseline = remapped
	}

	matchRes, err := match.MatchAll(activeFindings, remappedBaseline)
	if err != nil {
		receipt.ExitCode = model.ExitInternalError
		receipt.Verdict = "block"
		return receipt, err
	}

	records := matchRes.Records
	if in.TargetWaivers != nil {
		waiverEval, err := policy.ApplyWaivers(records, *in.TargetWaivers, now)
		if err != nil {
			receipt.ExitCode = model.ExitIntegrityFail
			receipt.Verdict = "block"
			return receipt, err
		}
		records = waiverEval.Records
		receipt.WaivedCount = waiverEval.WaivedFindings
		receipt.ExpiredWaiverHits = waiverEval.ExpiredHits
		receipt.ExpiringWaivers = waiverEval.ExpiringSoon
	}

	defaultMode := in.Policy.DefaultMode
	if bootstrapMode {
		defaultMode = model.ModeShadow
	}
	records, blockingCount, err := match.ApplyPolicyBlocking(records, effectiveToolModes, defaultMode, in.Policy.FailOn)
	if err != nil {
		receipt.ExitCode = model.ExitConfigError
		receipt.Verdict = "block"
		return receipt, err
	}

	// Invariant 2: Monotonic merge-base subset check when PR modifies baseline.json.
	if in.PRBaseline != nil {
		var mergeBase baseline.BaselineFile
		if in.MergeBaseBaseline != nil {
			mergeBase = *in.MergeBaseBaseline
		} else if bootstrapMode {
			emptyBase, err := baseline.BuildBaseline("", nil, nil)
			if err != nil {
				receipt.ExitCode = model.ExitInternalError
				receipt.Verdict = "block"
				return receipt, err
			}
			mergeBase = emptyBase
		} else {
			receipt.ExitCode = model.ExitIntegrityFail
			receipt.Verdict = "block"
			return receipt, fmt.Errorf("%w: PR modified baseline without merge-base baseline", baseline.ErrBaselineNotSubset)
		}

		if in.TargetMigrationMap != nil {
			migrated, err := baseline.ApplyTargetMigrationMap(mergeBase, *in.TargetMigrationMap)
			if err != nil {
				receipt.ExitCode = model.ExitIntegrityFail
				receipt.Verdict = "block"
				return receipt, err
			}
			mergeBase = migrated
		}

		allowedMod := baseline.AllowedModifiedHashesFromRecords(records)
		if _, err := baseline.VerifyMonotonicSubset(*in.PRBaseline, mergeBase, allowedMod); err != nil {
			receipt.ExitCode = model.ExitIntegrityFail
			receipt.Verdict = "block"
			return receipt, err
		}
	}

	// Scope-guarded burn-down partitioning (D_resolved).
	var resolvedDebt []ResolvedDebtRecord
	for _, slot := range matchRes.UnconsumedBaseline {
		if !toolsOK[slot.Entry.Tool] {
			continue
		}
		if !isWithinScannedRoots(slot.Entry.File, in.ScannedRoots) {
			continue
		}

		var disp model.DebtDisposition
		switch {
		case in.Policy.IsExcluded(slot.Entry.File):
			disp = model.DispositionExcluded
		case in.HeadFiles != nil && !in.HeadFiles[slot.Entry.File]:
			disp = model.DispositionRemoved
		default:
			disp = model.DispositionFixed
		}

		if effectiveScope == model.ScopeFull {
			resolvedDebt = append(resolvedDebt, ResolvedDebtRecord{
				Entry:        slot.Entry,
				Count:        slot.UnconsumedCount,
				Disposition:  disp,
				WasRenamed:   slot.WasRenamed,
				OriginalFile: slot.OriginalFile,
			})
			switch disp {
			case model.DispositionFixed:
				receipt.FixedCount += slot.UnconsumedCount
			case model.DispositionRemoved:
				receipt.RemovedCount += slot.UnconsumedCount
			case model.DispositionExcluded:
				receipt.ExcludedCount += slot.UnconsumedCount
			}
		} else {
			receipt.InformationalResolvedCount += slot.UnconsumedCount
		}
	}

	// Summary counts from final records.
	for _, rec := range records {
		switch rec.Classification {
		case model.ClassNew:
			receipt.NewCount++
		case model.ClassLegacy:
			receipt.LegacyCount++
		case model.ClassLegacyModified:
			receipt.LegacyModifiedCount++
		}
	}
	receipt.BlockingCount = blockingCount
	receipt.Records = records
	receipt.ResolvedDebt = resolvedDebt
	receipt.SuppressionAudit = in.SuppressionAudit

	suppressionBlocking := in.SuppressionAudit != nil && in.SuppressionAudit.Blocking
	if blockingCount > 0 || suppressionBlocking {
		receipt.Verdict = "block"
		receipt.ExitCode = model.ExitRegressions
	} else {
		receipt.Verdict = "pass"
		receipt.ExitCode = model.ExitPass
	}

	// Invariant 8: Deterministic decision_hash over canonical decision subset.
	hashIn := buildDecisionHashInput(in.GitContext, policyHash, baselineIntegrityHash, receipt)
	decisionHash, err := ComputeDecisionHash(hashIn)
	if err != nil {
		receipt.ExitCode = model.ExitInternalError
		receipt.Verdict = "block"
		return receipt, err
	}
	receipt.DecisionHash = decisionHash

	return receipt, nil
}

func buildDecisionHashInput(
	gctx gitctx.Context,
	policyHash string,
	baselineIntegrityHash string,
	receipt EvaluationReceipt,
) DecisionHashInput {
	var newRegs []DecisionFindingDigest
	var legMod []DecisionFindingDigest
	for _, rec := range receipt.Records {
		digest := DecisionFindingDigest{
			PrimaryKey:   rec.Finding.PrimaryKey,
			DetailHash:   rec.Finding.DetailHash,
			Severity:     rec.Finding.Severity,
			Blocking:     rec.Blocking,
			WaiverTicket: rec.WaiverTicket,
			StartLine:    rec.Finding.Span.StartLine,
			StartCol:     rec.Finding.Span.StartCol,
		}
		switch rec.Classification {
		case model.ClassNew:
			newRegs = append(newRegs, digest)
		case model.ClassLegacyModified:
			legMod = append(legMod, digest)
		}
	}

	var resolved []DecisionResolvedDigest
	for _, rd := range receipt.ResolvedDebt {
		resolved = append(resolved, DecisionResolvedDigest{
			PrimaryKey:  rd.Entry.PrimaryKey,
			DetailHash:  rd.Entry.DetailHash,
			Count:       rd.Count,
			Disposition: rd.Disposition,
		})
	}

	return DecisionHashInput{
		TargetTreeSHA:         gctx.TargetTreeSHA,
		HeadTreeSHA:           gctx.HeadTreeSHA,
		PolicyHash:            policyHash,
		BaselineIntegrityHash: baselineIntegrityHash,
		ScannerVersions:       receipt.ScannerVersions,
		Verdict:               receipt.Verdict,
		ExitCode:              receipt.ExitCode,
		NewRegressions:        newRegs,
		LegacyModified:        legMod,
		ResolvedDebt:          resolved,
	}
}

func isWithinScannedRoots(relPOSIX string, scannedRoots []string) bool {
	if len(scannedRoots) == 0 {
		return true
	}
	for _, root := range scannedRoots {
		norm := strings.Trim(strings.ReplaceAll(root, `\`, "/"), "/")
		if norm == "" || norm == "." {
			return true
		}
		if relPOSIX == norm || strings.HasPrefix(relPOSIX, norm+"/") {
			return true
		}
	}
	return false
}

func copyDurations(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
