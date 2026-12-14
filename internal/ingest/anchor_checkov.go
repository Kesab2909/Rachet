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
	"strings"
	"unicode/utf8"

	"github.com/Kesab2909/ratchet/internal/model"
)

// ErrInvalidCheckovJSON indicates a malformed native Checkov JSON document.
var ErrInvalidCheckovJSON = errors.New("invalid Checkov JSON document")

// CheckovExtractor resolves structural IaC resource anchors for Checkov findings.
type CheckovExtractor struct{}

// NewCheckovExtractor returns a new CheckovExtractor.
func NewCheckovExtractor() *CheckovExtractor {
	return &CheckovExtractor{}
}

// ToolName returns the canonical lowercase tool identifier "checkov".
func (e *CheckovExtractor) ToolName() string {
	return "checkov"
}

// ExtractAnchor resolves a line-independent resource address anchor for Checkov findings.
func (e *CheckovExtractor) ExtractAnchor(ctx AnchorContext) (AnchorResult, bool, error) {
	if ctx.Tool != "checkov" {
		return AnchorResult{}, false, nil
	}

	// 1. Check standard Checkov SARIF property keys.
	for _, key := range []string{"resource", "resource_address", "checkov_resource", "bc_resource_id"} {
		if raw, ok := ctx.Properties[key]; ok {
			if s, isStr := raw.(string); isStr {
				if cleaned := sanitizeCheckovToken(s); cleaned != "" {
					return AnchorResult{
						Anchor:     cleaned,
						WeakAnchor: false,
					}, true, nil
				}
			}
		}
	}

	// 2. Check LogicalLocations for IaC resource addresses.
	for _, loc := range ctx.LogicalLocations {
		cleaned := sanitizeCheckovToken(loc)
		if cleaned != "" && strings.Contains(cleaned, ".") && !strings.Contains(cleaned, " ") {
			return AnchorResult{
				Anchor:     cleaned,
				WeakAnchor: false,
			}, true, nil
		}
	}

	// 3. Scan .tf HCL block under RepoRoot if available.
	if ctx.RepoRoot != "" && strings.HasSuffix(strings.ToLower(ctx.File), ".tf") && ctx.Span.StartLine >= 1 {
		data, exists, err := readRepoFileBounded(ctx.RepoRoot, ctx.File, MaxYAMLBytes)
		if err != nil {
			return AnchorResult{}, false, err
		}
		if !exists {
			return AnchorResult{}, false, nil
		}

		if addr, blockText, ok := findEnclosingHCLBlock(string(data), ctx.Span.StartLine); ok {
			cleaned := sanitizeCheckovToken(addr)
			if cleaned != "" {
				var detailSnippet string
				if ctx.Snippet == "" {
					detailSnippet = blockText
				}
				return AnchorResult{
					Anchor:        cleaned,
					WeakAnchor:    false,
					DetailSnippet: detailSnippet,
				}, true, nil
			}
		}
	}

	return AnchorResult{}, false, nil
}

type checkovReport struct {
	CheckType string         `json:"check_type"`
	Results   checkovResults `json:"results"`
}

type checkovResults struct {
	FailedChecks []checkovFailedCheck `json:"failed_checks"`
}

type checkovFailedCheck struct {
	CheckID       string  `json:"check_id"`
	CheckName     string  `json:"check_name"`
	FilePath      string  `json:"file_path"`
	RepoFilePath  string  `json:"repo_file_path"`
	FileLineRange []int   `json:"file_line_range"`
	Resource      string  `json:"resource"`
	Severity      string  `json:"severity"`
	CodeBlock     [][]any `json:"code_block"`
}

// ParseCheckovJSONFile reads and parses a native Checkov JSON output file within configured limits.
func ParseCheckovJSONFile(path string, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	data, err := ReadBoundedFile(path, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}
	opts.Limits = limits
	return ParseCheckovJSON(bytes.NewReader(data), opts)
}

// ParseCheckovJSON parses native Checkov JSON (--output json) in either single-object
// or multi-framework array form and returns a unified ParsedSARIF result.
func ParseCheckovJSON(r io.Reader, opts ParseOptions) (*ParsedSARIF, error) {
	limits, err := resolveLimits(opts.Limits)
	if err != nil {
		return nil, err
	}

	raw, err := ReadBounded(r, limits.MaxSARIFBytes)
	if err != nil {
		return nil, err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidCheckovJSON)
	}

	var reports []checkovReport
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &reports); err != nil {
			return nil, fmt.Errorf("%w: JSON array decode failed: %v", ErrInvalidCheckovJSON, err)
		}
	case '{':
		var single checkovReport
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, fmt.Errorf("%w: JSON object decode failed: %v", ErrInvalidCheckovJSON, err)
		}
		reports = []checkovReport{single}
	default:
		return nil, fmt.Errorf("%w: expected JSON object or array", ErrInvalidCheckovJSON)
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

	for _, rep := range reports {
		for _, fc := range rep.Results.FailedChecks {
			if err := counter.Increment(); err != nil {
				return nil, err
			}

			ruleID := sanitizeKeyToken(fc.CheckID, limits.MaxStringLen)
			if ruleID == "" {
				return nil, fmt.Errorf("%w: failed check missing check_id", ErrInvalidCheckovJSON)
			}

			rawFile := fc.RepoFilePath
			if rawFile == "" {
				rawFile = fc.FilePath
			}
			file, err := SanitizeArtifactPath(rawFile)
			if err != nil {
				return nil, err
			}

			span, err := checkovLineRangeToSpan(fc.FileLineRange)
			if err != nil {
				return nil, err
			}

			codeBlockText := joinCheckovCodeBlock(fc.CodeBlock)

			var anchor string
			var weakAnchor bool
			if resAddr := sanitizeCheckovToken(fc.Resource); resAddr != "" {
				anchor = resAddr
				weakAnchor = false
			} else if norm := model.NormalizeSnippet(codeBlockText); norm != "" {
				sum := sha256.Sum256([]byte(norm))
				anchor = "ctx:" + hex.EncodeToString(sum[:])[:16]
				weakAnchor = false
			} else {
				okKey := ordinalKey{tool: "checkov", ruleID: ruleID, file: file}
				ordinals[okKey]++
				anchor = fmt.Sprintf("ordinal:%d", ordinals[okKey])
				weakAnchor = true
			}

			severity := mapCheckovSeverity(fc.Severity)
			message := SanitizeString(fc.CheckName, limits.MaxStringLen)
			if message == "" {
				message = ruleID
			}

			detailSrc := codeBlockText
			if detailSrc == "" {
				detailSrc = ruleID + "\n" + message
			}
			detailHash := model.ComputeDetailHash(detailSrc)

			pk, err := model.NewPrimaryKey("checkov", ruleID, file, anchor)
			if err != nil {
				return nil, fmt.Errorf("%w: primary key construction failed: %v", ErrInvalidCheckovJSON, err)
			}

			finding := model.Finding{
				Tool:       "checkov",
				RuleID:     ruleID,
				File:       file,
				Anchor:     anchor,
				WeakAnchor: weakAnchor,
				PrimaryKey: pk,
				DetailHash: detailHash,
				Severity:   severity,
				Message:    message,
				Span:       span,
			}
			if err := finding.Validate(); err != nil {
				return nil, fmt.Errorf("%w: finding validation failed: %v", ErrInvalidCheckovJSON, err)
			}

			out.Findings = append(out.Findings, finding)
		}
	}

	out.TotalResults = counter.Count()
	slices.SortFunc(out.Findings, model.CompareFindings)
	return out, nil
}

func checkovLineRangeToSpan(rng []int) (model.SourceSpan, error) {
	for _, v := range rng {
		if v < 0 {
			return model.SourceSpan{}, fmt.Errorf("%w: negative line number %d in file_line_range", ErrInvalidCheckovJSON, v)
		}
	}
	startLine := 1
	endLine := 0
	if len(rng) >= 1 && rng[0] > 0 {
		startLine = rng[0]
	}
	if len(rng) >= 2 && rng[1] > 0 {
		endLine = rng[1]
	}
	span := model.SourceSpan{
		StartLine: startLine,
		EndLine:   endLine,
	}
	if err := span.Validate(); err != nil {
		return model.SourceSpan{}, fmt.Errorf("%w: invalid file_line_range: %v", ErrInvalidCheckovJSON, err)
	}
	return span, nil
}

func joinCheckovCodeBlock(rows [][]any) string {
	if len(rows) == 0 {
		return ""
	}
	lines := make([]string, 0, len(rows))
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		if text, ok := row[1].(string); ok {
			lines = append(lines, text)
		}
	}
	return strings.Join(lines, "\n")
}

func mapCheckovSeverity(raw string) model.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return model.SeverityCritical
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	case "info":
		return model.SeverityInfo
	default:
		return model.SeverityMedium
	}
}

func readRepoFileBounded(repoRoot, relFile string, maxBytes int64) ([]byte, bool, error) {
	slashPath := filepath.FromSlash(relFile)
	if !filepath.IsLocal(slashPath) {
		return nil, false, fmt.Errorf("%w: non-local path %q", ErrPathTraversal, relFile)
	}

	absRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	target := filepath.Join(absRoot, slashPath)
	if _, err := os.Lstat(target); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	relCheck, err := filepath.Rel(absRoot, resolvedTarget)
	if err != nil || !filepath.IsLocal(relCheck) || relCheck == "." {
		return nil, false, fmt.Errorf("%w: path %q escapes repo root", ErrPathTraversal, relFile)
	}

	data, err := ReadBoundedFile(resolvedTarget, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// findEnclosingHCLBlock scans top-level Terraform HCL blocks (resource, data, module)
// while ignoring braces inside strings and comments, returning the address and block text
// for the block enclosing targetLine.
func findEnclosingHCLBlock(src string, targetLine int) (address string, blockText string, ok bool) {
	n := len(src)
	line := 1
	depth := 0

	inString := false
	inLineComment := false
	inBlockComment := false

	blockActive := false
	blockAddr := ""
	blockStartLine := 0
	blockStartOffset := 0

	// Track start of current line at depth 0 for header parsing.
	lineStartOffset := 0

	for i := 0; i < n; i++ {
		ch := src[i]

		if inLineComment {
			if ch == '\n' {
				inLineComment = false
				line++
				lineStartOffset = i + 1
			}
			continue
		}

		if inBlockComment {
			if ch == '\n' {
				line++
				lineStartOffset = i + 1
			} else if ch == '*' && i+1 < n && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}

		if inString {
			if ch == '\\' && i+1 < n {
				if src[i+1] == '\n' {
					line++
					lineStartOffset = i + 2
				}
				i++
				continue
			}
			if ch == '\n' {
				line++
				lineStartOffset = i + 1
			} else if ch == '"' {
				inString = false
			}
			continue
		}

		switch ch {
		case '#':
			inLineComment = true
		case '/':
			if i+1 < n && src[i+1] == '/' {
				inLineComment = true
				i++
			} else if i+1 < n && src[i+1] == '*' {
				inBlockComment = true
				i++
			}
		case '"':
			inString = true
		case '\n':
			line++
			lineStartOffset = i + 1
		case '{':
			if depth == 0 {
				header := strings.TrimSpace(src[lineStartOffset:i])
				if addr, matched := parseHCLBlockHeader(header); matched {
					blockActive = true
					blockAddr = addr
					blockStartLine = line
					blockStartOffset = lineStartOffset
				}
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && blockActive {
					blockEndLine := line
					blockEndOffset := i + 1
					if targetLine >= blockStartLine && targetLine <= blockEndLine {
						return blockAddr, src[blockStartOffset:blockEndOffset], true
					}
					blockActive = false
					blockAddr = ""
				}
			}
		}
	}

	return "", "", false
}

func parseHCLBlockHeader(header string) (string, bool) {
	// Expected forms:
	//   resource "type" "name"
	//   data "type" "name"
	//   module "name"
	tokens := splitHCLHeaderTokens(header)
	if len(tokens) < 2 {
		return "", false
	}
	switch tokens[0] {
	case "resource":
		if len(tokens) >= 3 && tokens[1] != "" && tokens[2] != "" {
			return tokens[1] + "." + tokens[2], true
		}
	case "data":
		if len(tokens) >= 3 && tokens[1] != "" && tokens[2] != "" {
			return "data." + tokens[1] + "." + tokens[2], true
		}
	case "module":
		if tokens[1] != "" {
			return "module." + tokens[1], true
		}
	}
	return "", false
}

func splitHCLHeaderTokens(s string) []string {
	var tokens []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			start := i
			for i < len(s) && s[i] != '"' {
				i++
			}
			tokens = append(tokens, s[start:i])
			if i < len(s) {
				i++
			}
			continue
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' {
			i++
		}
		tokens = append(tokens, s[start:i])
	}
	return tokens
}

func sanitizeCheckovToken(s string) string {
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
