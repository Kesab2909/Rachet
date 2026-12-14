package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Kesab2909/ratchet/internal/model"
)

// ErrInvalidSARIF indicates a malformed or unsupported SARIF 2.1.0 document.
var ErrInvalidSARIF = errors.New("invalid SARIF 2.1.0 document")

// AnchorContext provides normalized finding context to tool-specific AnchorExtractors.
type AnchorContext struct {
	Tool             string
	RuleID           string
	File             string
	Span             model.SourceSpan
	Snippet          string
	LogicalLocations []string
	Fingerprints     map[string]string
	Properties       map[string]any
	RepoRoot         string
}

// AnchorResult is returned by an AnchorExtractor when it handles a finding.
type AnchorResult struct {
	Anchor         string
	WeakAnchor     bool
	DetailSnippet  string
	SecretRedacted bool
}

// AnchorExtractor allows tool-specific structural anchor extraction.
type AnchorExtractor interface {
	ToolName() string
	ExtractAnchor(ctx AnchorContext) (AnchorResult, bool, error)
}

// ParseOptions configures SARIF 2.1.0 ingestion.
type ParseOptions struct {
	ToolOverride string
	RepoRoot     string
	Limits       Limits
	Extractors   map[string]AnchorExtractor
}

// ParsedSARIF contains normalized findings and scanner metadata from a SARIF document.
type ParsedSARIF struct {
	Findings        []model.Finding
	ScannerVersions map[string]string
	TotalResults    int
}

type sarifLog struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           *int              `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Fingerprints        map[string]string `json:"fingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region"`
	ContextRegion    *sarifRegion          `json:"contextRegion"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int                   `json:"startLine"`
	StartColumn int                   `json:"startColumn"`
	EndLine     int                   `json:"endLine"`
	EndColumn   int                   `json:"endColumn"`
	Snippet     *sarifArtifactContent `json:"snippet"`
}

type sarifArtifactContent struct {
	Text string `json:"text"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

type ordinalKey struct {
	tool   string
	ruleID string
	file   string
}

// ParseSARIFFile reads and parses a SARIF 2.1.0 file within configured byte and result limits.
func ParseSARIFFile(path string, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	data, err := ReadBoundedFile(path, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}
	opts.Limits = limits
	return ParseSARIF(bytes.NewReader(data), opts)
}

// ParseSARIF parses a SARIF 2.1.0 stream within configured byte and result limits.
func ParseSARIF(r io.Reader, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}

	raw, err := ReadBounded(r, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}

	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		return nil, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidSARIF, err)
	}

	if log.Version != "2.1.0" {
		return nil, fmt.Errorf("%w: unsupported version %q (expected 2.1.0)", ErrInvalidSARIF, log.Version)
	}

	counter, err := NewResultCounter(limits.MaxResults)
	if err != nil {
		return nil, err
	}

	out := &ParsedSARIF{
		Findings:        make([]model.Finding, 0),
		ScannerVersions: make(map[string]string),
	}
	ordinals := make(map[ordinalKey]int)

	for runIdx, run := range log.Runs {
		toolName := opts.ToolOverride
		if toolName == "" {
			toolName = run.Tool.Driver.Name
		}
		tool := sanitizeKeyToken(strings.ToLower(strings.TrimSpace(toolName)), limits.MaxStringLen)
		if tool == "" {
			return nil, fmt.Errorf("%w: run[%d] missing tool driver name", ErrInvalidSARIF, runIdx)
		}

		ver := run.Tool.Driver.SemanticVersion
		if ver == "" {
			ver = run.Tool.Driver.Version
		}
		if ver != "" {
			out.ScannerVersions[tool] = SanitizeString(ver, limits.MaxStringLen)
		}

		ruleByID := make(map[string]sarifRule, len(run.Tool.Driver.Rules))
		for _, rule := range run.Tool.Driver.Rules {
			if rule.ID != "" {
				ruleByID[rule.ID] = rule
			}
		}

		for resIdx, res := range run.Results {
			if err := counter.Increment(); err != nil {
				return nil, err
			}

			ruleMeta, rawRuleID := resolveRuleMetadata(res, run.Tool.Driver.Rules, ruleByID)
			ruleID := sanitizeKeyToken(rawRuleID, limits.MaxStringLen)
			if ruleID == "" {
				return nil, fmt.Errorf("%w: run[%d].results[%d] missing ruleId", ErrInvalidSARIF, runIdx, resIdx)
			}

			if len(res.Locations) == 0 || res.Locations[0].PhysicalLocation == nil {
				return nil, fmt.Errorf("%w: run[%d].results[%d] missing physicalLocation", ErrInvalidSARIF, runIdx, resIdx)
			}
			loc := res.Locations[0]
			phys := loc.PhysicalLocation

			file, err := SanitizeArtifactPath(phys.ArtifactLocation.URI)
			if err != nil {
				return nil, err
			}

			span := extractSpan(phys.Region)
			if err := span.Validate(); err != nil {
				return nil, fmt.Errorf("%w: run[%d].results[%d] invalid region: %v", ErrInvalidSARIF, runIdx, resIdx, err)
			}

			regionSnippet := extractSnippet(phys.Region)
			contextSnippet := extractSnippet(phys.ContextRegion)
			rawSnippet := regionSnippet
			if rawSnippet == "" {
				rawSnippet = contextSnippet
			}

			logicalLocs := extractLogicalLocations(loc.LogicalLocations, limits.MaxStringLen)
			fingerprints := mergeFingerprints(res.PartialFingerprints, res.Fingerprints, limits.MaxStringLen)

			anchorCtx := AnchorContext{
				Tool:             tool,
				RuleID:           ruleID,
				File:             file,
				Span:             span,
				Snippet:          rawSnippet,
				LogicalLocations: logicalLocs,
				Fingerprints:     fingerprints,
				Properties:       res.Properties,
				RepoRoot:         opts.RepoRoot,
			}

			anchorRes, err := resolveAnchor(anchorCtx, contextSnippet, opts.Extractors, ordinals, limits)
			if err != nil {
				return nil, err
			}

			effectiveLevel := res.Level
			if effectiveLevel == "" {
				effectiveLevel = ruleMeta.DefaultConfiguration.Level
			}
			scorePtr := extractSecuritySeverity(ruleMeta.Properties)
			severity := model.NormalizeSARIFLevel(effectiveLevel, scorePtr)

			rawMsg := res.Message.Text
			if anchorRes.SecretRedacted {
				rawMsg = scrubSecretFromMessage(rawMsg, regionSnippet, contextSnippet, res.Properties)
			}
			message := SanitizeString(rawMsg, limits.MaxStringLen)

			detailSrc := anchorRes.DetailSnippet
			if !anchorRes.SecretRedacted {
				if detailSrc == "" {
					detailSrc = regionSnippet
				}
				if detailSrc == "" {
					detailSrc = contextSnippet
				}
			}
			if detailSrc == "" {
				detailSrc = ruleID + "\n" + message
			}
			detailHash := model.ComputeDetailHash(detailSrc)

			pk, err := model.NewPrimaryKey(tool, ruleID, file, anchorRes.Anchor)
			if err != nil {
				return nil, fmt.Errorf("%w: failed to construct primary key: %v", ErrInvalidSARIF, err)
			}

			finding := model.Finding{
				Tool:           tool,
				RuleID:         ruleID,
				File:           file,
				Anchor:         anchorRes.Anchor,
				WeakAnchor:     anchorRes.WeakAnchor,
				PrimaryKey:     pk,
				DetailHash:     detailHash,
				Severity:       severity,
				Message:        message,
				Span:           span,
				SecretRedacted: anchorRes.SecretRedacted,
			}
			if err := finding.Validate(); err != nil {
				return nil, fmt.Errorf("%w: finding validation failed: %v", ErrInvalidSARIF, err)
			}

			out.Findings = append(out.Findings, finding)
		}
	}

	out.TotalResults = counter.Count()
	slices.SortFunc(out.Findings, model.CompareFindings)
	return out, nil
}

func resolveLimits(l Limits) (Limits, error) {
	if l == (Limits{}) {
		return DefaultLimits(), nil
	}
	if err := l.Validate(); err != nil {
		return Limits{}, err
	}
	return l, nil
}

func resolveRuleMetadata(res sarifResult, rules []sarifRule, byID map[string]sarifRule) (sarifRule, string) {
	rawID := res.RuleID
	if rawID != "" {
		if rule, ok := byID[rawID]; ok {
			return rule, rawID
		}
	}
	if res.RuleIndex != nil {
		idx := *res.RuleIndex
		if idx >= 0 && idx < len(rules) {
			rule := rules[idx]
			if rawID == "" {
				rawID = rule.ID
			}
			return rule, rawID
		}
	}
	return sarifRule{}, rawID
}

func extractSecuritySeverity(props map[string]any) *float64 {
	if len(props) == 0 {
		return nil
	}
	raw, ok := props["security-severity"]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case float64:
		return &v
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return nil
		}
		return &parsed
	default:
		return nil
	}
}

func extractSpan(region *sarifRegion) model.SourceSpan {
	if region == nil {
		return model.ZeroSpan()
	}
	return model.SourceSpan{
		StartLine: region.StartLine,
		StartCol:  region.StartColumn,
		EndLine:   region.EndLine,
		EndCol:    region.EndColumn,
	}
}

func extractSnippet(region *sarifRegion) string {
	if region == nil || region.Snippet == nil {
		return ""
	}
	return region.Snippet.Text
}

func extractLogicalLocations(locs []sarifLogicalLocation, maxLen int) []string {
	if len(locs) == 0 {
		return nil
	}
	out := make([]string, 0, len(locs))
	for _, l := range locs {
		candidate := l.FullyQualifiedName
		if candidate == "" {
			candidate = l.Name
		}
		cleaned := SanitizeString(candidate, maxLen)
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}

func mergeFingerprints(partial, full map[string]string, maxLen int) map[string]string {
	if len(partial) == 0 && len(full) == 0 {
		return nil
	}
	out := make(map[string]string, len(partial)+len(full))
	for k, v := range partial {
		sk := SanitizeString(k, maxLen)
		if sk != "" {
			out[sk] = SanitizeString(v, maxLen)
		}
	}
	for k, v := range full {
		sk := SanitizeString(k, maxLen)
		if sk != "" {
			out[sk] = SanitizeString(v, maxLen)
		}
	}
	return out
}

func resolveAnchor(
	ctx AnchorContext,
	contextSnippet string,
	extractors map[string]AnchorExtractor,
	ordinals map[ordinalKey]int,
	limits Limits,
) (AnchorResult, error) {
	if extractor, ok := extractors[ctx.Tool]; ok && extractor != nil {
		res, matched, err := extractor.ExtractAnchor(ctx)
		if err != nil {
			return AnchorResult{}, fmt.Errorf("extractor %s failed: %w", ctx.Tool, err)
		}
		if matched {
			cleaned := sanitizeKeyToken(res.Anchor, limits.MaxStringLen)
			if cleaned == "" {
				return AnchorResult{}, fmt.Errorf("extractor %s returned empty anchor", ctx.Tool)
			}
			res.Anchor = cleaned
			return res, nil
		}
	}

	// 1. Logical Location
	for _, loc := range ctx.LogicalLocations {
		cleaned := sanitizeKeyToken(loc, limits.MaxStringLen)
		if cleaned != "" {
			return AnchorResult{
				Anchor:     "logical:" + cleaned,
				WeakAnchor: false,
			}, nil
		}
	}

	// 2. Normalized 3-Line Context Hash
	surrounding := contextSnippet
	if surrounding == "" && ctx.RepoRoot != "" {
		surrounding = readContextLines(ctx.RepoRoot, ctx.File, ctx.Span.StartLine, limits.MaxSARIFBytes)
	}
	if surrounding != "" {
		norm := model.NormalizeSnippet(surrounding)
		if norm != "" {
			sum := sha256.Sum256([]byte(norm))
			prefix := hex.EncodeToString(sum[:])[:16]
			return AnchorResult{
				Anchor:     "ctx:" + prefix,
				WeakAnchor: false,
			}, nil
		}
	}

	// 3. File Ordinal Fallback
	okKey := ordinalKey{tool: ctx.Tool, ruleID: ctx.RuleID, file: ctx.File}
	ordinals[okKey]++
	return AnchorResult{
		Anchor:     fmt.Sprintf("ordinal:%d", ordinals[okKey]),
		WeakAnchor: true,
	}, nil
}

func readContextLines(repoRoot, relFile string, startLine int, maxBytes int64) string {
	if repoRoot == "" || startLine < 1 || !filepath.IsLocal(filepath.FromSlash(relFile)) {
		return ""
	}
	absRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		return ""
	}
	target := filepath.Join(absRoot, filepath.FromSlash(relFile))
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return ""
	}
	relCheck, err := filepath.Rel(absRoot, resolvedTarget)
	if err != nil || !filepath.IsLocal(relCheck) || relCheck == "." {
		return ""
	}

	info, err := os.Stat(resolvedTarget)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}

	data, err := ReadBoundedFile(resolvedTarget, maxBytes)
	if err != nil {
		return ""
	}

	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")

	from := max(0, startLine-2)
	to := min(len(lines), startLine+1)
	if from >= to {
		return ""
	}
	return strings.Join(lines[from:to], "\n")
}

// sanitizeKeyToken strips PrimaryKey delimiter '|' and ASCII control characters,
// clamps to maxLen, and trims surrounding whitespace.
func sanitizeKeyToken(s string, maxLen int) string {
	if maxLen <= 0 || maxLen > MaxStringLen {
		maxLen = MaxStringLen
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if r == '|' || r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func scrubSecretFromMessage(msg, regionSnippet, contextSnippet string, props map[string]any) string {
	out := msg
	for _, candidate := range []string{
		strings.TrimSpace(regionSnippet),
		regionSnippet,
		strings.TrimSpace(contextSnippet),
		contextSnippet,
	} {
		if candidate != "" {
			out = strings.ReplaceAll(out, candidate, "[REDACTED]")
		}
	}
	if props != nil {
		for _, k := range []string{"secret", "match"} {
			if raw, ok := props[k]; ok {
				if s, isStr := raw.(string); isStr && s != "" {
					out = strings.ReplaceAll(out, s, "[REDACTED]")
				}
			}
		}
	}
	return out
}
