package model

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SourceSpan identifies a 1-based line/column range within a source file.
type SourceSpan struct {
	StartLine int `json:"start_line"`
	StartCol  int `json:"start_col,omitempty"`
	EndLine   int `json:"end_line,omitempty"`
	EndCol    int `json:"end_col,omitempty"`
}

// ZeroSpan returns an empty SourceSpan representing an unspecified location.
func ZeroSpan() SourceSpan {
	return SourceSpan{}
}

// IsZero reports whether all span coordinates are zero.
func (s SourceSpan) IsZero() bool {
	return s.StartLine == 0 && s.StartCol == 0 && s.EndLine == 0 && s.EndCol == 0
}

// Validate enforces strict bounds on a non-zero SourceSpan.
func (s SourceSpan) Validate() error {
	if s.StartLine < 1 {
		return fmt.Errorf("invalid source span: start_line must be >= 1, got %d", s.StartLine)
	}
	if s.StartCol < 0 {
		return fmt.Errorf("invalid source span: start_col must be >= 0, got %d", s.StartCol)
	}
	if s.EndLine < 0 {
		return fmt.Errorf("invalid source span: end_line must be >= 0, got %d", s.EndLine)
	}
	if s.EndCol < 0 {
		return fmt.Errorf("invalid source span: end_col must be >= 0, got %d", s.EndCol)
	}
	if s.EndLine != 0 && s.EndLine < s.StartLine {
		return fmt.Errorf("invalid source span: end_line (%d) < start_line (%d)", s.EndLine, s.StartLine)
	}
	if s.EndLine == s.StartLine && s.StartCol > 0 && s.EndCol > 0 && s.EndCol < s.StartCol {
		return fmt.Errorf("invalid source span: end_col (%d) < start_col (%d) on line %d", s.EndCol, s.StartCol, s.StartLine)
	}
	return nil
}

// CompareSpans orders two SourceSpans deterministically by StartLine, StartCol, EndLine, EndCol ascending.
func CompareSpans(a, b SourceSpan) int {
	if c := cmp.Compare(a.StartLine, b.StartLine); c != 0 {
		return c
	}
	if c := cmp.Compare(a.StartCol, b.StartCol); c != 0 {
		return c
	}
	if c := cmp.Compare(a.EndLine, b.EndLine); c != 0 {
		return c
	}
	return cmp.Compare(a.EndCol, b.EndCol)
}

// PrimaryKey is the canonical 4-part finding identifier: tool|rule_id|remapped_path|anchor.
type PrimaryKey string

// NewPrimaryKey constructs and validates a canonical PrimaryKey.
func NewPrimaryKey(tool, ruleID, file, anchor string) (PrimaryKey, error) {
	if err := validateKeyComponent("tool", tool); err != nil {
		return "", err
	}
	if err := validateKeyComponent("rule_id", ruleID); err != nil {
		return "", err
	}
	normFile, err := normalizeAndValidateKeyFile(file)
	if err != nil {
		return "", err
	}
	if err := validateKeyComponent("anchor", anchor); err != nil {
		return "", err
	}
	return PrimaryKey(tool + "|" + ruleID + "|" + normFile + "|" + anchor), nil
}

// Parse splits a PrimaryKey into its 4 validated components.
func (k PrimaryKey) Parse() (tool, ruleID, file, anchor string, err error) {
	parts := strings.Split(string(k), "|")
	if len(parts) != 4 {
		return "", "", "", "", fmt.Errorf("invalid primary key %q: expected 4 pipe-delimited components, got %d", string(k), len(parts))
	}
	tool, ruleID, file, anchor = parts[0], parts[1], parts[2], parts[3]
	if err := validateKeyComponent("tool", tool); err != nil {
		return "", "", "", "", err
	}
	if err := validateKeyComponent("rule_id", ruleID); err != nil {
		return "", "", "", "", err
	}
	if strings.Contains(file, `\`) {
		return "", "", "", "", fmt.Errorf("invalid primary key file %q: must use forward slashes", file)
	}
	if _, err := normalizeAndValidateKeyFile(file); err != nil {
		return "", "", "", "", err
	}
	if err := validateKeyComponent("anchor", anchor); err != nil {
		return "", "", "", "", err
	}
	return tool, ruleID, file, anchor, nil
}

// WithRemappedFile returns a new PrimaryKey with the file component replaced by newFile.
func (k PrimaryKey) WithRemappedFile(newFile string) (PrimaryKey, error) {
	tool, ruleID, _, anchor, err := k.Parse()
	if err != nil {
		return "", err
	}
	return NewPrimaryKey(tool, ruleID, newFile, anchor)
}

// String returns the string representation of PrimaryKey.
func (k PrimaryKey) String() string {
	return string(k)
}

// MarshalJSON encodes PrimaryKey as a JSON string after validating its structure.
func (k PrimaryKey) MarshalJSON() ([]byte, error) {
	if _, _, _, _, err := k.Parse(); err != nil {
		return nil, err
	}
	return json.Marshal(string(k))
}

// UnmarshalJSON decodes a JSON string into PrimaryKey and validates it via Parse().
func (k *PrimaryKey) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("cannot unmarshal null into primary_key")
	}
	var raw string
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("invalid JSON for primary_key: %w", err)
	}
	pk := PrimaryKey(raw)
	if _, _, _, _, err := pk.Parse(); err != nil {
		return err
	}
	*k = pk
	return nil
}

func validateKeyComponent(name, val string) error {
	if val == "" {
		return fmt.Errorf("primary key %s must not be empty", name)
	}
	for _, r := range val {
		if r == '|' || r == '\r' || r == '\n' || r == '\x00' || r < 0x20 || r == 0x7f {
			return fmt.Errorf("primary key %s contains forbidden character %q", name, r)
		}
	}
	return nil
}

func normalizeAndValidateKeyFile(file string) (string, error) {
	if err := validateKeyComponent("file", file); err != nil {
		return "", err
	}
	norm := strings.ReplaceAll(file, `\`, "/")
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("primary key file %q must be relative (leading '/' forbidden)", file)
	}
	segments := strings.Split(norm, "/")
	for _, seg := range segments {
		if seg == ".." {
			return "", fmt.Errorf("primary key file %q contains forbidden '..' traversal segment", file)
		}
		if seg == "" {
			return "", fmt.Errorf("primary key file %q contains empty path segment", file)
		}
	}
	return norm, nil
}

// DetailHash is a lowercase 64-character SHA-256 hex digest of a normalized snippet.
type DetailHash string

// NormalizeSnippet canonicalizes a source snippet so formatting, blank lines,
// CRLF vs. LF, and full-line comments do not alter the digest.
func NormalizeSnippet(rawSnippet string) string {
	s := strings.ReplaceAll(rawSnippet, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		collapsed := collapseHorizontalWhitespace(trimmed)
		if collapsed == "" {
			continue
		}
		out = append(out, collapsed)
	}
	return strings.Join(out, "\n")
}

func collapseHorizontalWhitespace(line string) string {
	var b strings.Builder
	b.Grow(len(line))

	var quote byte
	escaped := false
	pendingSpace := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if pendingSpace {
				b.WriteByte(' ')
				pendingSpace = false
			}
			b.WriteByte(ch)
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}

		if ch == ' ' || ch == '\t' {
			pendingSpace = true
			continue
		}

		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		}
		b.WriteByte(ch)
	}

	return b.String()
}

// ComputeDetailHash normalizes rawSnippet and returns its lowercase SHA-256 DetailHash.
func ComputeDetailHash(rawSnippet string) DetailHash {
	norm := NormalizeSnippet(rawSnippet)
	sum := sha256.Sum256([]byte(norm))
	return DetailHash(hex.EncodeToString(sum[:]))
}

// ParseDetailHash validates that s is a 64-character lowercase hexadecimal SHA-256 digest.
func ParseDetailHash(s string) (DetailHash, error) {
	if len(s) != 64 {
		return "", fmt.Errorf("invalid detail_hash length %d: expected 64", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return "", fmt.Errorf("invalid detail_hash character %q at index %d: expected lowercase hex", c, i)
		}
	}
	return DetailHash(s), nil
}

// String returns the string representation of DetailHash.
func (d DetailHash) String() string {
	return string(d)
}

// MarshalJSON encodes DetailHash as a JSON string after validating its format.
func (d DetailHash) MarshalJSON() ([]byte, error) {
	if _, err := ParseDetailHash(string(d)); err != nil {
		return nil, err
	}
	return json.Marshal(string(d))
}

// UnmarshalJSON decodes a JSON string into DetailHash and validates it via ParseDetailHash.
func (d *DetailHash) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("cannot unmarshal null into detail_hash")
	}
	var raw string
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("invalid JSON for detail_hash: %w", err)
	}
	parsed, err := ParseDetailHash(raw)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// Finding represents a normalized security finding emitted by a scanner.
type Finding struct {
	Tool           string     `json:"tool"`
	RuleID         string     `json:"rule_id"`
	File           string     `json:"file"`
	Anchor         string     `json:"anchor"`
	WeakAnchor     bool       `json:"weak_anchor,omitempty"`
	PrimaryKey     PrimaryKey `json:"primary_key"`
	DetailHash     DetailHash `json:"detail_hash"`
	Severity       Severity   `json:"severity"`
	Message        string     `json:"message"`
	Span           SourceSpan `json:"span"`
	SecretRedacted bool       `json:"secret_redacted,omitempty"`
}

// Validate enforces structural and cross-field consistency on a Finding.
func (f Finding) Validate() error {
	if !f.Severity.IsValid() {
		return fmt.Errorf("finding has invalid severity %q", f.Severity)
	}
	if _, err := ParseDetailHash(string(f.DetailHash)); err != nil {
		return fmt.Errorf("finding has invalid detail_hash: %w", err)
	}
	tool, ruleID, file, anchor, err := f.PrimaryKey.Parse()
	if err != nil {
		return fmt.Errorf("finding has invalid primary_key: %w", err)
	}
	if tool != f.Tool || ruleID != f.RuleID || file != f.File || anchor != f.Anchor {
		return fmt.Errorf(
			"finding primary_key (%s|%s|%s|%s) does not match fields (%s|%s|%s|%s)",
			tool, ruleID, file, anchor,
			f.Tool, f.RuleID, f.File, f.Anchor,
		)
	}
	if !f.Span.IsZero() {
		if err := f.Span.Validate(); err != nil {
			return fmt.Errorf("finding has invalid span: %w", err)
		}
	}
	return nil
}

// CompareFindings provides a deterministic total ordering across Findings.
func CompareFindings(a, b Finding) int {
	if c := cmp.Compare(a.PrimaryKey, b.PrimaryKey); c != 0 {
		return c
	}
	if c := cmp.Compare(a.DetailHash, b.DetailHash); c != 0 {
		return c
	}
	if c := CompareSpans(a.Span, b.Span); c != 0 {
		return c
	}
	if c := cmp.Compare(b.Severity.Rank(), a.Severity.Rank()); c != 0 {
		return c
	}
	return cmp.Compare(a.Message, b.Message)
}

// BaselineEntry represents a persisted finding record in a Ratchet baseline.
type BaselineEntry struct {
	PrimaryKey PrimaryKey `json:"primary_key"`
	Tool       string     `json:"tool"`
	RuleID     string     `json:"rule_id"`
	File       string     `json:"file"`
	Anchor     string     `json:"anchor"`
	DetailHash DetailHash `json:"detail_hash"`
	Count      int        `json:"count"`
	Severity   Severity   `json:"severity,omitempty"`
	FirstSeen  string     `json:"first_seen"`
	WeakAnchor bool       `json:"weak_anchor,omitempty"`
}

// Validate enforces invariants on a BaselineEntry.
func (e BaselineEntry) Validate() error {
	if e.Count < 1 {
		return fmt.Errorf("baseline entry count must be >= 1, got %d", e.Count)
	}
	tool, ruleID, file, anchor, err := e.PrimaryKey.Parse()
	if err != nil {
		return fmt.Errorf("baseline entry has invalid primary_key: %w", err)
	}
	if tool != e.Tool || ruleID != e.RuleID || file != e.File || anchor != e.Anchor {
		return fmt.Errorf(
			"baseline entry primary_key (%s|%s|%s|%s) does not match fields (%s|%s|%s|%s)",
			tool, ruleID, file, anchor,
			e.Tool, e.RuleID, e.File, e.Anchor,
		)
	}
	if _, err := ParseDetailHash(string(e.DetailHash)); err != nil {
		return fmt.Errorf("baseline entry has invalid detail_hash: %w", err)
	}
	if e.Severity != "" && !e.Severity.IsValid() {
		return fmt.Errorf("baseline entry has invalid severity %q", e.Severity)
	}
	if e.FirstSeen == "" {
		return fmt.Errorf("baseline entry first_seen must not be empty")
	}
	if _, err := time.Parse(time.RFC3339, e.FirstSeen); err != nil {
		return fmt.Errorf("baseline entry first_seen %q is not valid RFC3339: %w", e.FirstSeen, err)
	}
	return nil
}

// CompareBaselineEntries sorts BaselineEntries deterministically by PrimaryKey then DetailHash ascending.
func CompareBaselineEntries(a, b BaselineEntry) int {
	if c := cmp.Compare(a.PrimaryKey, b.PrimaryKey); c != 0 {
		return c
	}
	return cmp.Compare(a.DetailHash, b.DetailHash)
}

// MatchRecord pairs a current Finding with its baseline classification and policy outcome.
type MatchRecord struct {
	Finding           Finding         `json:"finding"`
	Classification    Classification  `json:"classification"`
	BaselineEntry     *BaselineEntry  `json:"baseline_entry,omitempty"`
	SeverityEscalated bool            `json:"severity_escalated,omitempty"`
	Blocking          bool            `json:"blocking"`
	WaiverTicket      string          `json:"waiver_ticket,omitempty"`
	Disposition       DebtDisposition `json:"disposition,omitempty"`
}

// CanonicalJSON encodes v as deterministic, HTML-unescaped compact JSON without a trailing newline.
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
