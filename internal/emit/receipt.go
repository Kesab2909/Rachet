package emit

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

// ReceiptSchemaVersion is the canonical schema version for Ratchet JSON receipts.
const ReceiptSchemaVersion = "1"

// ReceiptGitInfo records resolved Git metadata for a Ratchet evaluation receipt.
type ReceiptGitInfo struct {
	TargetRef       string `json:"target_ref"`
	TargetCommitSHA string `json:"target_commit_sha"`
	TargetTreeSHA   string `json:"target_tree_sha"`
	HeadCommitSHA   string `json:"head_commit_sha"`
	HeadTreeSHA     string `json:"head_tree_sha"`
	MergeBaseSHA    string `json:"merge_base_sha"`
	EventName       string `json:"event_name"`
}

// ReceiptCounts summarizes all finding, debt, and suppression counts.
type ReceiptCounts struct {
	TotalScanned          int `json:"total_scanned"`
	Blocking              int `json:"blocking"`
	New                   int `json:"new"`
	LegacyModified        int `json:"legacy_modified"`
	Legacy                int `json:"legacy"`
	Waived                int `json:"waived"`
	ExpiredWaiverHits     int `json:"expired_waiver_hits"`
	Fixed                 int `json:"fixed"`
	Removed               int `json:"removed"`
	Excluded              int `json:"excluded"`
	InformationalResolved int `json:"informational_resolved"`
	NewSuppressions       int `json:"new_suppressions"`
}

// ReceiptDocument is the standardized machine-readable Ratchet JSON receipt.
type ReceiptDocument struct {
	SchemaVersion    string                         `json:"schema_version"`
	RatchetVersion   string                         `json:"ratchet_version"`
	DecisionHash     string                         `json:"decision_hash"`
	Verdict          string                         `json:"verdict"`
	ExitCode         model.ExitCode                 `json:"exit_code"`
	Scope            model.Scope                    `json:"scope"`
	BootstrapMode    bool                           `json:"bootstrap_mode"`
	BaseAheadWarning bool                           `json:"base_ahead_warning"`
	Git              ReceiptGitInfo                 `json:"git"`
	Counts           ReceiptCounts                  `json:"counts"`
	ScannerStatuses  map[string]model.ScannerStatus `json:"scanner_statuses"`
	ScannerVersions  map[string]string              `json:"scanner_versions"`
	Records          []model.MatchRecord            `json:"records"`
	ResolvedDebt     []engine.ResolvedDebtRecord    `json:"resolved_debt"`
	SuppressionAudit *policy.SuppressionAuditResult `json:"suppression_audit,omitempty"`
	ExpiringWaivers  []policy.WaiverStatus          `json:"expiring_waivers"`
	EvaluatedAtUTC   string                         `json:"evaluated_at_utc,omitempty"`
	RunURL           string                         `json:"run_url,omitempty"`
	DurationsMS      map[string]int64               `json:"durations_ms"`
}

// BuildReceiptDocument constructs a normalized ReceiptDocument from an EvaluationReceipt.
func BuildReceiptDocument(receipt engine.EvaluationReceipt) ReceiptDocument {
	return BuildReceiptDocumentWithContext(receipt, "", gitctx.Context{})
}

// BuildReceiptDocumentWithContext constructs a ReceiptDocument populated with scope and Git context.
func BuildReceiptDocumentWithContext(receipt engine.EvaluationReceipt, scope model.Scope, gctx gitctx.Context) ReceiptDocument {
	if !scope.IsValid() {
		scope = model.ScopeChanged
	}

	records := make([]model.MatchRecord, len(receipt.Records))
	for i, rec := range receipt.Records {
		rec.Finding.Message = SanitizeSingleLine(rec.Finding.Message, 0)
		records[i] = rec
	}

	resolved := make([]engine.ResolvedDebtRecord, len(receipt.ResolvedDebt))
	copy(resolved, receipt.ResolvedDebt)

	expiring := make([]policy.WaiverStatus, len(receipt.ExpiringWaivers))
	copy(expiring, receipt.ExpiringWaivers)

	statuses := make(map[string]model.ScannerStatus, len(receipt.ToolStatuses))
	for k, v := range receipt.ToolStatuses {
		statuses[k] = v
	}

	versions := make(map[string]string, len(receipt.ScannerVersions))
	for k, v := range receipt.ScannerVersions {
		versions[k] = v
	}

	durations := make(map[string]int64, len(receipt.DurationsMS))
	for k, v := range receipt.DurationsMS {
		durations[k] = v
	}

	suppCount := 0
	if receipt.SuppressionAudit != nil {
		suppCount = receipt.SuppressionAudit.NewCount
	}

	return ReceiptDocument{
		SchemaVersion:    ReceiptSchemaVersion,
		RatchetVersion:   buildinfo.Current().Version,
		DecisionHash:     receipt.DecisionHash,
		Verdict:          receipt.Verdict,
		ExitCode:         receipt.ExitCode,
		Scope:            scope,
		BootstrapMode:    receipt.BootstrapMode,
		BaseAheadWarning: receipt.BaseAheadWarning,
		Git: ReceiptGitInfo{
			TargetRef:       gctx.TargetRef,
			TargetCommitSHA: gctx.TargetCommitSHA,
			TargetTreeSHA:   gctx.TargetTreeSHA,
			HeadCommitSHA:   gctx.HeadCommitSHA,
			HeadTreeSHA:     gctx.HeadTreeSHA,
			MergeBaseSHA:    gctx.MergeBaseSHA,
			EventName:       gctx.EventName,
		},
		Counts: ReceiptCounts{
			TotalScanned:          len(receipt.Records) + receipt.ExcludedFindingCount,
			Blocking:              receipt.BlockingCount,
			New:                   receipt.NewCount,
			LegacyModified:        receipt.LegacyModifiedCount,
			Legacy:                receipt.LegacyCount,
			Waived:                receipt.WaivedCount,
			ExpiredWaiverHits:     receipt.ExpiredWaiverHits,
			Fixed:                 receipt.FixedCount,
			Removed:               receipt.RemovedCount,
			Excluded:              receipt.ExcludedCount,
			InformationalResolved: receipt.InformationalResolvedCount,
			NewSuppressions:       suppCount,
		},
		ScannerStatuses:  statuses,
		ScannerVersions:  versions,
		Records:          records,
		ResolvedDebt:     resolved,
		SuppressionAudit: receipt.SuppressionAudit,
		ExpiringWaivers:  expiring,
		EvaluatedAtUTC:   receipt.EvaluatedAtUTC,
		RunURL:           receipt.RunURL,
		DurationsMS:      durations,
	}
}

// RenderJSONReceipt serializes a ReceiptDocument deterministically with SetEscapeHTML(false).
func RenderJSONReceipt(receipt engine.EvaluationReceipt, pretty bool) ([]byte, error) {
	doc := BuildReceiptDocument(receipt)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type sarifOutputLog struct {
	Schema  string           `json:"$schema"`
	Version string           `json:"version"`
	Runs    []sarifOutputRun `json:"runs"`
}

type sarifOutputRun struct {
	Tool    sarifOutputTool     `json:"tool"`
	Results []sarifOutputResult `json:"results"`
}

type sarifOutputTool struct {
	Driver sarifOutputDriver `json:"driver"`
}

type sarifOutputDriver struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Rules   []sarifOutputRule `json:"rules"`
}

type sarifOutputRule struct {
	ID                   string                `json:"id"`
	ShortDescription     sarifOutputText       `json:"shortDescription"`
	DefaultConfiguration sarifOutputRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any        `json:"properties,omitempty"`
}

type sarifOutputRuleConfig struct {
	Level string `json:"level"`
}

type sarifOutputText struct {
	Text string `json:"text"`
}

type sarifOutputResult struct {
	RuleID              string                `json:"ruleId"`
	Level               string                `json:"level"`
	Message             sarifOutputText       `json:"message"`
	Locations           []sarifOutputLocation `json:"locations"`
	PartialFingerprints map[string]string     `json:"partialFingerprints"`
	Properties          map[string]any        `json:"properties"`
}

type sarifOutputLocation struct {
	PhysicalLocation sarifOutputPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifOutputLogical `json:"logicalLocations,omitempty"`
}

type sarifOutputPhysical struct {
	ArtifactLocation sarifOutputArtifact `json:"artifactLocation"`
	Region           sarifOutputRegion   `json:"region"`
}

type sarifOutputArtifact struct {
	URI string `json:"uri"`
}

type sarifOutputRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

type sarifOutputLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

// RenderSARIF emits a valid SARIF 2.1.0 document containing only actionable findings
// (Blocking, ClassNew, or ClassLegacyModified), omitting ClassLegacy/ClassWaived/ClassResolved.
func RenderSARIF(receipt engine.EvaluationReceipt) ([]byte, error) {
	actionable := make([]model.MatchRecord, 0)
	for _, rec := range receipt.Records {
		if rec.Blocking || rec.Classification == model.ClassNew || rec.Classification == model.ClassLegacyModified {
			actionable = append(actionable, rec)
		}
	}
	slices.SortFunc(actionable, func(a, b model.MatchRecord) int {
		return model.CompareFindings(a.Finding, b.Finding)
	})

	rulesMap := make(map[string]sarifOutputRule)
	results := make([]sarifOutputResult, 0, len(actionable))

	for _, rec := range actionable {
		ruleID := rec.Finding.Tool + "/" + rec.Finding.RuleID
		level := sarifLevelForSeverity(rec.Finding.Severity)
		secScore := sarifScoreForSeverity(rec.Finding.Severity)

		if _, exists := rulesMap[ruleID]; !exists {
			shortDesc := SanitizeSingleLine(rec.Finding.Message, 256)
			if shortDesc == "" {
				shortDesc = ruleID
			}
			rulesMap[ruleID] = sarifOutputRule{
				ID:                   ruleID,
				ShortDescription:     sarifOutputText{Text: shortDesc},
				DefaultConfiguration: sarifOutputRuleConfig{Level: level},
				Properties: map[string]any{
					"security-severity": secScore,
				},
			}
		}

		startLine := rec.Finding.Span.StartLine
		if startLine < 1 {
			startLine = 1
		}
		region := sarifOutputRegion{
			StartLine:   startLine,
			StartColumn: rec.Finding.Span.StartCol,
			EndLine:     rec.Finding.Span.EndLine,
			EndColumn:   rec.Finding.Span.EndCol,
		}

		msg := fmt.Sprintf("[%s] %s", rec.Classification, SanitizeSingleLine(rec.Finding.Message, 0))
		results = append(results, sarifOutputResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifOutputText{Text: msg},
			Locations: []sarifOutputLocation{
				{
					PhysicalLocation: sarifOutputPhysical{
						ArtifactLocation: sarifOutputArtifact{URI: rec.Finding.File},
						Region:           region,
					},
					LogicalLocations: []sarifOutputLogical{
						{FullyQualifiedName: rec.Finding.Anchor},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"ratchet/primaryKey/v1": string(rec.Finding.PrimaryKey),
				"ratchet/detailHash/v1": string(rec.Finding.DetailHash),
			},
			Properties: map[string]any{
				"ratchet_classification":  string(rec.Classification),
				"ratchet_blocking":        rec.Blocking,
				"ratchet_primary_key":     string(rec.Finding.PrimaryKey),
				"ratchet_detail_hash":     string(rec.Finding.DetailHash),
				"ratchet_decision_hash":   receipt.DecisionHash,
				"ratchet_secret_redacted": rec.Finding.SecretRedacted,
			},
		})
	}

	rulesList := make([]sarifOutputRule, 0, len(rulesMap))
	for _, r := range rulesMap {
		rulesList = append(rulesList, r)
	}
	slices.SortFunc(rulesList, func(a, b sarifOutputRule) int {
		return cmp.Compare(a.ID, b.ID)
	})

	doc := sarifOutputLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifOutputRun{
			{
				Tool: sarifOutputTool{
					Driver: sarifOutputDriver{
						Name:    "ratchet",
						Version: buildinfo.Current().Version,
						Rules:   rulesList,
					},
				},
				Results: results,
			},
		},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteArtifactFile atomically writes data to filePath, creating parent directories and
// failing closed if filePath is a symlink or directory.
func WriteArtifactFile(filePath string, data []byte) error {
	if strings.TrimSpace(filePath) == "" {
		return fmt.Errorf("artifact path must not be empty")
	}

	if info, err := os.Lstat(filePath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink at %q", filePath)
		}
		if info.IsDir() {
			return fmt.Errorf("artifact path %q is a directory", filePath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".ratchet-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// WriteJSONReceiptFile renders and atomically writes a pretty JSON receipt to filePath.
func WriteJSONReceiptFile(filePath string, receipt engine.EvaluationReceipt) error {
	data, err := RenderJSONReceipt(receipt, true)
	if err != nil {
		return err
	}
	return WriteArtifactFile(filePath, data)
}

// WriteSARIFFile renders and atomically writes a SARIF 2.1.0 artifact to filePath.
func WriteSARIFFile(filePath string, receipt engine.EvaluationReceipt) error {
	data, err := RenderSARIF(receipt)
	if err != nil {
		return err
	}
	return WriteArtifactFile(filePath, data)
}

func sarifLevelForSeverity(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func sarifScoreForSeverity(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical:
		return "9.5"
	case model.SeverityHigh:
		return "8.0"
	case model.SeverityMedium:
		return "5.5"
	case model.SeverityLow:
		return "2.5"
	default:
		return "0.0"
	}
}
