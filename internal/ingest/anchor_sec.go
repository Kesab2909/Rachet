package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Kesab2909/ratchet/internal/model"
)

var (
	ErrInvalidTrivyJSON    = errors.New("invalid Trivy JSON document")
	ErrInvalidGitleaksJSON = errors.New("invalid Gitleaks JSON document")
)

// TrivyExtractor resolves structural anchors for Trivy SARIF findings.
type TrivyExtractor struct{}

// NewTrivyExtractor returns a new TrivyExtractor.
func NewTrivyExtractor() *TrivyExtractor {
	return &TrivyExtractor{}
}

// ToolName returns the canonical lowercase tool identifier "trivy".
func (e *TrivyExtractor) ToolName() string {
	return "trivy"
}

// ExtractAnchor resolves fingerprint or package/resource anchors for Trivy findings.
func (e *TrivyExtractor) ExtractAnchor(ctx AnchorContext) (AnchorResult, bool, error) {
	if ctx.Tool != "trivy" {
		return AnchorResult{}, false, nil
	}

	if fp := extractPreferredFingerprint(ctx.Fingerprints, "trivy/v1", "primaryLocationLineHash", "primaryocationLineHash"); fp != "" {
		return AnchorResult{
			Anchor:     "fp:" + fp,
			WeakAnchor: false,
		}, true, nil
	}

	if pkg := extractPropertyString(ctx.Properties, "PkgName", "pkgName"); pkg != "" {
		ver := extractPropertyString(ctx.Properties, "InstalledVersion", "installedVersion")
		anchor := "pkg:" + pkg
		if ver != "" {
			anchor += "@" + ver
		}
		return AnchorResult{
			Anchor:     sanitizeSecToken(anchor),
			WeakAnchor: false,
		}, true, nil
	}

	if res := extractPropertyString(ctx.Properties, "Resource", "resource", "AVDID", "avdID", "VulnerabilityID", "vulnerabilityID"); res != "" {
		return AnchorResult{
			Anchor:     "resource:" + res,
			WeakAnchor: false,
		}, true, nil
	}

	for _, loc := range ctx.LogicalLocations {
		if cleaned := sanitizeSecToken(loc); cleaned != "" {
			return AnchorResult{
				Anchor:     "resource:" + cleaned,
				WeakAnchor: false,
			}, true, nil
		}
	}

	return AnchorResult{}, false, nil
}

// GitleaksExtractor resolves structural anchors and enforces secret redaction for Gitleaks SARIF findings.
type GitleaksExtractor struct{}

// NewGitleaksExtractor returns a new GitleaksExtractor.
func NewGitleaksExtractor() *GitleaksExtractor {
	return &GitleaksExtractor{}
}

// ToolName returns the canonical lowercase tool identifier "gitleaks".
func (e *GitleaksExtractor) ToolName() string {
	return "gitleaks"
}

// ExtractAnchor resolves fingerprint or line anchors for Gitleaks findings and redacts secret material.
func (e *GitleaksExtractor) ExtractAnchor(ctx AnchorContext) (AnchorResult, bool, error) {
	if ctx.Tool != "gitleaks" {
		return AnchorResult{}, false, nil
	}

	rawSecret := extractPropertyStringRaw(ctx.Properties, "secret", "Secret")
	var detailSnippet string
	switch {
	case rawSecret != "":
		detailSnippet = "secret_sha256:" + sha256Hex(rawSecret)
	case ctx.Snippet != "":
		detailSnippet = "secret_sha256:" + sha256Hex(ctx.Snippet)
	}

	if fp := extractPreferredFingerprint(ctx.Fingerprints, "gitleaks/v1", "fingerprint"); fp != "" {
		return AnchorResult{
			Anchor:         "fp:" + fp,
			WeakAnchor:     false,
			DetailSnippet:  detailSnippet,
			SecretRedacted: true,
		}, true, nil
	}

	if ctx.Span.StartLine >= 1 {
		return AnchorResult{
			Anchor:         fmt.Sprintf("line:%d", ctx.Span.StartLine),
			WeakAnchor:     false,
			DetailSnippet:  detailSnippet,
			SecretRedacted: true,
		}, true, nil
	}

	return AnchorResult{}, false, nil
}

type trivyReport struct {
	SchemaVersion int           `json:"SchemaVersion"`
	Metadata      trivyMetadata `json:"Metadata"`
	Results       []trivyResult `json:"Results"`
}

type trivyMetadata struct {
	Trivy trivyVersionMeta `json:"Trivy"`
}

type trivyVersionMeta struct {
	Version string `json:"Version"`
}

type trivyResult struct {
	Target            string               `json:"Target"`
	Class             string               `json:"Class"`
	Type              string               `json:"Type"`
	Vulnerabilities   []trivyVulnerability `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconfig     `json:"Misconfigurations"`
	Secrets           []trivySecret        `json:"Secrets"`
}

type trivyVulnerability struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
	Severity         string `json:"Severity"`
}

type trivyMisconfig struct {
	ID            string             `json:"ID"`
	AVDID         string             `json:"AVDID"`
	Title         string             `json:"Title"`
	Description   string             `json:"Description"`
	Message       string             `json:"Message"`
	Severity      string             `json:"Severity"`
	CauseMetadata trivyCauseMetadata `json:"CauseMetadata"`
	IacMetadata   trivyIacMetadata   `json:"IacMetadata"`
}

type trivyCauseMetadata struct {
	Resource  string        `json:"Resource"`
	StartLine int           `json:"StartLine"`
	EndLine   int           `json:"EndLine"`
	Code      trivyCodeInfo `json:"Code"`
}

type trivyIacMetadata struct {
	Resource string `json:"Resource"`
}

type trivyCodeInfo struct {
	Lines []trivyCodeLine `json:"Lines"`
}

type trivyCodeLine struct {
	Number  int    `json:"Number"`
	Content string `json:"Content"`
}

type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	Match     string `json:"Match"`
}

// ParseTrivyJSONFile reads and parses a native Trivy JSON report within configured limits.
func ParseTrivyJSONFile(path string, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	data, err := ReadBoundedFile(path, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}
	opts.Limits = limits
	return ParseTrivyJSON(bytes.NewReader(data), opts)
}

// ParseTrivyJSON parses a native Trivy JSON report into a unified ParsedSARIF result.
func ParseTrivyJSON(r io.Reader, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	raw, err := ReadBounded(r, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: expected JSON object", ErrInvalidTrivyJSON)
	}

	var report trivyReport
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return nil, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidTrivyJSON, err)
	}
	if report.SchemaVersion != 0 && report.SchemaVersion != 2 {
		return nil, fmt.Errorf("%w: unsupported SchemaVersion %d", ErrInvalidTrivyJSON, report.SchemaVersion)
	}

	counter, err := NewResultCounter(limits.MaxResults)
	if err != nil {
		return nil, err
	}

	out := &ParsedSARIF{
		Findings:        make([]model.Finding, 0),
		ScannerVersions: make(map[string]string),
	}
	if report.Metadata.Trivy.Version != "" {
		out.ScannerVersions["trivy"] = SanitizeString(report.Metadata.Trivy.Version, limits.MaxStringLen)
	}
	ordinals := make(map[ordinalKey]int)

	for _, res := range report.Results {
		totalInResult := len(res.Vulnerabilities) + len(res.Misconfigurations) + len(res.Secrets)
		if totalInResult == 0 {
			continue
		}
		file, err := SanitizeArtifactPath(res.Target)
		if err != nil {
			return nil, err
		}

		for _, v := range res.Vulnerabilities {
			if err := counter.Increment(); err != nil {
				return nil, err
			}
			ruleID := sanitizeKeyToken(v.VulnerabilityID, limits.MaxStringLen)
			if ruleID == "" {
				return nil, fmt.Errorf("%w: vulnerability missing VulnerabilityID", ErrInvalidTrivyJSON)
			}

			pkgName := sanitizeSecToken(v.PkgName)
			var anchor string
			var weak bool
			if pkgName != "" {
				anchor = "pkg:" + pkgName
				if ver := sanitizeSecToken(v.InstalledVersion); ver != "" {
					anchor += "@" + ver
				}
			} else {
				okKey := ordinalKey{tool: "trivy", ruleID: ruleID, file: file}
				ordinals[okKey]++
				anchor = fmt.Sprintf("ordinal:%d", ordinals[okKey])
				weak = true
			}

			msg := SanitizeString(firstNonEmpty(v.Title, v.Description, ruleID), limits.MaxStringLen)
			detailSrc := v.VulnerabilityID + "\n" + v.PkgName + "\n" + v.InstalledVersion
			f, err := buildValidatedFinding("trivy", ruleID, file, anchor, weak, model.ComputeDetailHash(detailSrc), mapTrivySeverity(v.Severity), msg, model.SourceSpan{StartLine: 1}, false)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidTrivyJSON, err)
			}
			out.Findings = append(out.Findings, f)
		}

		for _, m := range res.Misconfigurations {
			if err := counter.Increment(); err != nil {
				return nil, err
			}
			ruleID := sanitizeKeyToken(firstNonEmpty(m.AVDID, m.ID), limits.MaxStringLen)
			if ruleID == "" {
				return nil, fmt.Errorf("%w: misconfiguration missing ID/AVDID", ErrInvalidTrivyJSON)
			}

			span, err := trivyLinesToSpan(m.CauseMetadata.StartLine, m.CauseMetadata.EndLine)
			if err != nil {
				return nil, err
			}
			code := joinTrivyCodeLines(m.CauseMetadata.Code.Lines)

			resAddr := sanitizeSecToken(firstNonEmpty(m.CauseMetadata.Resource, m.IacMetadata.Resource))
			var anchor string
			var weak bool
			switch {
			case resAddr != "":
				anchor = resAddr
			case model.NormalizeSnippet(code) != "":
				anchor = "ctx:" + sha256Hex(model.NormalizeSnippet(code))[:16]
			default:
				okKey := ordinalKey{tool: "trivy", ruleID: ruleID, file: file}
				ordinals[okKey]++
				anchor = fmt.Sprintf("ordinal:%d", ordinals[okKey])
				weak = true
			}

			msg := SanitizeString(firstNonEmpty(m.Message, m.Title, m.Description, ruleID), limits.MaxStringLen)
			detailSrc := code
			if detailSrc == "" {
				detailSrc = ruleID + "\n" + msg
			}
			f, err := buildValidatedFinding("trivy", ruleID, file, anchor, weak, model.ComputeDetailHash(detailSrc), mapTrivySeverity(m.Severity), msg, span, false)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidTrivyJSON, err)
			}
			out.Findings = append(out.Findings, f)
		}

		for _, s := range res.Secrets {
			if err := counter.Increment(); err != nil {
				return nil, err
			}
			ruleID := sanitizeKeyToken(s.RuleID, limits.MaxStringLen)
			if ruleID == "" {
				return nil, fmt.Errorf("%w: secret finding missing RuleID", ErrInvalidTrivyJSON)
			}

			span, err := trivyLinesToSpan(s.StartLine, s.EndLine)
			if err != nil {
				return nil, err
			}

			var anchor string
			var weak bool
			if s.StartLine >= 1 {
				anchor = fmt.Sprintf("line:%d", s.StartLine)
			} else {
				okKey := ordinalKey{tool: "trivy", ruleID: ruleID, file: file}
				ordinals[okKey]++
				anchor = fmt.Sprintf("ordinal:%d", ordinals[okKey])
				weak = true
			}

			sev := mapTrivySeverity(s.Severity)
			if s.Severity == "" {
				sev = model.SeverityHigh
			}

			rawTitle := firstNonEmpty(s.Title, "Secret detected (redacted)")
			if s.Match != "" {
				rawTitle = strings.ReplaceAll(rawTitle, s.Match, "[REDACTED]")
			}
			msg := SanitizeString(rawTitle, limits.MaxStringLen)
			detailHash := model.ComputeDetailHash("secret:" + sha256Hex(s.Match))

			f, err := buildValidatedFinding("trivy", ruleID, file, anchor, weak, detailHash, sev, msg, span, true)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidTrivyJSON, err)
			}
			out.Findings = append(out.Findings, f)
		}
	}

	out.TotalResults = counter.Count()
	slices.SortFunc(out.Findings, model.CompareFindings)
	return out, nil
}

type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	StartColumn int    `json:"StartColumn"`
	EndColumn   int    `json:"EndColumn"`
	Match       string `json:"Match"`
	Secret      string `json:"Secret"`
	File        string `json:"File"`
	Fingerprint string `json:"Fingerprint"`
}

// ParseGitleaksJSONFile reads and parses a native Gitleaks JSON report within configured limits.
func ParseGitleaksJSONFile(path string, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	data, err := ReadBoundedFile(path, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}
	opts.Limits = limits
	return ParseGitleaksJSON(bytes.NewReader(data), opts)
}

// ParseGitleaksJSON parses a native Gitleaks JSON array report and enforces strict secret redaction.
func ParseGitleaksJSON(r io.Reader, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	raw, err := ReadBounded(r, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, fmt.Errorf("%w: expected JSON array", ErrInvalidGitleaksJSON)
	}

	var items []gitleaksFinding
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidGitleaksJSON, err)
	}

	counter, err := NewResultCounter(limits.MaxResults)
	if err != nil {
		return nil, err
	}

	out := &ParsedSARIF{
		Findings:        make([]model.Finding, 0, len(items)),
		ScannerVersions: make(map[string]string),
	}
	ordinals := make(map[ordinalKey]int)

	for _, item := range items {
		if err := counter.Increment(); err != nil {
			return nil, err
		}

		ruleID := sanitizeKeyToken(item.RuleID, limits.MaxStringLen)
		if ruleID == "" {
			return nil, fmt.Errorf("%w: finding missing RuleID", ErrInvalidGitleaksJSON)
		}

		file, err := SanitizeArtifactPath(item.File)
		if err != nil {
			return nil, err
		}

		if item.StartLine < 0 || item.EndLine < 0 || item.StartColumn < 0 || item.EndColumn < 0 {
			return nil, fmt.Errorf("%w: negative span coordinate", ErrInvalidGitleaksJSON)
		}
		startLine := item.StartLine
		if startLine == 0 {
			startLine = 1
		}
		span := model.SourceSpan{
			StartLine: startLine,
			StartCol:  item.StartColumn,
			EndLine:   item.EndLine,
			EndCol:    item.EndColumn,
		}
		if err := span.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid span: %v", ErrInvalidGitleaksJSON, err)
		}

		var anchor string
		var weak bool
		if fp := sanitizeSecToken(item.Fingerprint); fp != "" {
			anchor = "fp:" + fp
		} else if item.StartLine >= 1 {
			anchor = fmt.Sprintf("line:%d", item.StartLine)
		} else {
			okKey := ordinalKey{tool: "gitleaks", ruleID: ruleID, file: file}
			ordinals[okKey]++
			anchor = fmt.Sprintf("ordinal:%d", ordinals[okKey])
			weak = true
		}

		secretOrMatch := firstNonEmpty(item.Secret, item.Match, ruleID)
		detailHash := model.ComputeDetailHash("secret_sha256:" + sha256Hex(secretOrMatch))

		desc := firstNonEmpty(item.Description, "Secret detected (redacted)")
		for _, rawSec := range []string{item.Secret, item.Match} {
			if rawSec != "" {
				desc = strings.ReplaceAll(desc, rawSec, "[REDACTED]")
			}
		}
		msg := SanitizeString(desc, limits.MaxStringLen)

		f, err := buildValidatedFinding("gitleaks", ruleID, file, anchor, weak, detailHash, model.SeverityHigh, msg, span, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidGitleaksJSON, err)
		}
		out.Findings = append(out.Findings, f)
	}

	out.TotalResults = counter.Count()
	slices.SortFunc(out.Findings, model.CompareFindings)
	return out, nil
}

func buildValidatedFinding(
	tool, ruleID, file, anchor string,
	weak bool,
	detailHash model.DetailHash,
	sev model.Severity,
	msg string,
	span model.SourceSpan,
	secretRedacted bool,
) (model.Finding, error) {
	pk, err := model.NewPrimaryKey(tool, ruleID, file, anchor)
	if err != nil {
		return model.Finding{}, err
	}
	f := model.Finding{
		Tool:           tool,
		RuleID:         ruleID,
		File:           file,
		Anchor:         anchor,
		WeakAnchor:     weak,
		PrimaryKey:     pk,
		DetailHash:     detailHash,
		Severity:       sev,
		Message:        msg,
		Span:           span,
		SecretRedacted: secretRedacted,
	}
	if err := f.Validate(); err != nil {
		return model.Finding{}, err
	}
	return f, nil
}

func extractPreferredFingerprint(fps map[string]string, preferred ...string) string {
	if len(fps) == 0 {
		return ""
	}
	for _, k := range preferred {
		if v := sanitizeSecToken(fps[k]); v != "" {
			return v
		}
	}
	keys := make([]string, 0, len(fps))
	for k := range fps {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if v := sanitizeSecToken(fps[k]); v != "" {
			return v
		}
	}
	return ""
}

func extractPropertyString(props map[string]any, keys ...string) string {
	raw := extractPropertyStringRaw(props, keys...)
	if raw == "" {
		return ""
	}
	return sanitizeSecToken(raw)
}

func extractPropertyStringRaw(props map[string]any, keys ...string) string {
	if len(props) == 0 {
		return ""
	}
	for _, k := range keys {
		if raw, ok := props[k]; ok {
			if s, isStr := raw.(string); isStr && s != "" {
				return s
			}
		}
	}
	return ""
}

func trivyLinesToSpan(startLine, endLine int) (model.SourceSpan, error) {
	if startLine < 0 || endLine < 0 {
		return model.SourceSpan{}, fmt.Errorf("%w: negative line number", ErrInvalidTrivyJSON)
	}
	if startLine == 0 {
		startLine = 1
	}
	span := model.SourceSpan{StartLine: startLine, EndLine: endLine}
	if err := span.Validate(); err != nil {
		return model.SourceSpan{}, fmt.Errorf("%w: invalid span: %v", ErrInvalidTrivyJSON, err)
	}
	return span, nil
}

func joinTrivyCodeLines(lines []trivyCodeLine) string {
	if len(lines) == 0 {
		return ""
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, l.Content)
	}
	return strings.Join(out, "\n")
}

func mapTrivySeverity(raw string) model.Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return model.SeverityCritical
	case "HIGH":
		return model.SeverityHigh
	case "MEDIUM":
		return model.SeverityMedium
	case "LOW":
		return model.SeverityLow
	case "INFO", "UNKNOWN":
		return model.SeverityInfo
	default:
		return model.SeverityMedium
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sanitizeSecToken(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), MaxStringLen))

	pendingSpace := false
	for _, r := range s {
		if r == '|' || r < 0x20 || r == 0x7f {
			continue
		}
		if r == ' ' || r == '\t' {
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		rLen := utf8.RuneLen(r)
		needSpace := 0
		if pendingSpace {
			needSpace = 1
		}
		if b.Len()+needSpace+rLen > MaxStringLen {
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
