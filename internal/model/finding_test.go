package model

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestSourceSpanValidateAndCompare(t *testing.T) {
	if !ZeroSpan().IsZero() {
		t.Fatal("ZeroSpan().IsZero() = false, want true")
	}

	validTests := []struct {
		name string
		span SourceSpan
	}{
		{name: "single line only", span: SourceSpan{StartLine: 10}},
		{name: "single line with cols", span: SourceSpan{StartLine: 10, StartCol: 5, EndLine: 10, EndCol: 5}},
		{name: "multi line", span: SourceSpan{StartLine: 10, StartCol: 12, EndLine: 15, EndCol: 2}},
	}
	for _, tc := range validTests {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := tc.span.Validate(); err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
		})
	}

	invalidTests := []struct {
		name string
		span SourceSpan
	}{
		{name: "zero start line", span: SourceSpan{StartLine: 0}},
		{name: "negative start line", span: SourceSpan{StartLine: -1}},
		{name: "negative start col", span: SourceSpan{StartLine: 1, StartCol: -1}},
		{name: "negative end line", span: SourceSpan{StartLine: 1, EndLine: -2}},
		{name: "negative end col", span: SourceSpan{StartLine: 1, EndCol: -1}},
		{name: "end line before start line", span: SourceSpan{StartLine: 10, EndLine: 9}},
		{name: "end col before start col on same line", span: SourceSpan{StartLine: 10, StartCol: 8, EndLine: 10, EndCol: 7}},
	}
	for _, tc := range invalidTests {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if err := tc.span.Validate(); err == nil {
				t.Fatalf("Validate() expected error for %+v, got nil", tc.span)
			}
		})
	}

	compareTests := []struct {
		name string
		a, b SourceSpan
		want int
	}{
		{name: "equal", a: SourceSpan{StartLine: 5, StartCol: 2, EndLine: 5, EndCol: 10}, b: SourceSpan{StartLine: 5, StartCol: 2, EndLine: 5, EndCol: 10}, want: 0},
		{name: "start line asc", a: SourceSpan{StartLine: 4, StartCol: 99}, b: SourceSpan{StartLine: 5, StartCol: 1}, want: -1},
		{name: "start col asc", a: SourceSpan{StartLine: 5, StartCol: 1}, b: SourceSpan{StartLine: 5, StartCol: 2}, want: -1},
		{name: "end line asc", a: SourceSpan{StartLine: 5, StartCol: 2, EndLine: 6}, b: SourceSpan{StartLine: 5, StartCol: 2, EndLine: 7}, want: -1},
		{name: "end col desc", a: SourceSpan{StartLine: 5, StartCol: 2, EndLine: 6, EndCol: 9}, b: SourceSpan{StartLine: 5, StartCol: 2, EndLine: 6, EndCol: 3}, want: 1},
	}
	for _, tc := range compareTests {
		t.Run("compare_"+tc.name, func(t *testing.T) {
			if got := CompareSpans(tc.a, tc.b); got != tc.want {
				t.Fatalf("CompareSpans() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestPrimaryKeyLifecycle(t *testing.T) {
	pk, err := NewPrimaryKey("zizmor", "unpinned-uses", `.github\workflows\deploy.yml`, "jobs.deploy.steps[actions/checkout]")
	if err != nil {
		t.Fatalf("NewPrimaryKey() unexpected error: %v", err)
	}
	wantPK := PrimaryKey("zizmor|unpinned-uses|.github/workflows/deploy.yml|jobs.deploy.steps[actions/checkout]")
	if pk != wantPK {
		t.Fatalf("NewPrimaryKey() = %q, want %q", pk, wantPK)
	}

	tool, ruleID, file, anchor, err := pk.Parse()
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if tool != "zizmor" || ruleID != "unpinned-uses" || file != ".github/workflows/deploy.yml" || anchor != "jobs.deploy.steps[actions/checkout]" {
		t.Fatalf("Parse() got (%q, %q, %q, %q)", tool, ruleID, file, anchor)
	}

	remapped, err := pk.WithRemappedFile("ci/workflows/deploy.yml")
	if err != nil {
		t.Fatalf("WithRemappedFile() unexpected error: %v", err)
	}
	if remapped.String() != "zizmor|unpinned-uses|ci/workflows/deploy.yml|jobs.deploy.steps[actions/checkout]" {
		t.Fatalf("WithRemappedFile() = %q", remapped)
	}

	// JSON round-trip
	raw, err := json.Marshal(pk)
	if err != nil {
		t.Fatalf("json.Marshal(PrimaryKey) unexpected error: %v", err)
	}
	var decoded PrimaryKey
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(PrimaryKey) unexpected error: %v", err)
	}
	if decoded != pk {
		t.Fatalf("PrimaryKey JSON round-trip = %q, want %q", decoded, pk)
	}

	invalidCases := []struct {
		name                     string
		tool, rule, file, anchor string
	}{
		{name: "empty tool", tool: "", rule: "r", file: "a.go", anchor: "fn"},
		{name: "empty rule", tool: "t", rule: "", file: "a.go", anchor: "fn"},
		{name: "empty file", tool: "t", rule: "r", file: "", anchor: "fn"},
		{name: "empty anchor", tool: "t", rule: "r", file: "a.go", anchor: ""},
		{name: "pipe in tool", tool: "t|x", rule: "r", file: "a.go", anchor: "fn"},
		{name: "pipe in rule", tool: "t", rule: "r|x", file: "a.go", anchor: "fn"},
		{name: "pipe in file", tool: "t", rule: "r", file: "a|b.go", anchor: "fn"},
		{name: "pipe in anchor", tool: "t", rule: "r", file: "a.go", anchor: "fn|1"},
		{name: "newline in anchor", tool: "t", rule: "r", file: "a.go", anchor: "fn\nx"},
		{name: "carriage return in rule", tool: "t", rule: "r\rx", file: "a.go", anchor: "fn"},
		{name: "nul byte in tool", tool: "t\x00", rule: "r", file: "a.go", anchor: "fn"},
		{name: "leading slash in file", tool: "t", rule: "r", file: "/etc/passwd", anchor: "fn"},
		{name: "dotdot traversal", tool: "t", rule: "r", file: "../secret.go", anchor: "fn"},
		{name: "nested dotdot traversal", tool: "t", rule: "r", file: "a/../../secret.go", anchor: "fn"},
		{name: "windows dotdot traversal", tool: "t", rule: "r", file: `a\..\secret.go`, anchor: "fn"},
	}
	for _, tc := range invalidCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, err := NewPrimaryKey(tc.tool, tc.rule, tc.file, tc.anchor); err == nil {
				t.Fatalf("NewPrimaryKey(%q, %q, %q, %q) expected error, got nil", tc.tool, tc.rule, tc.file, tc.anchor)
			}
		})
	}

	// Parse/JSON rejection on malformed raw PrimaryKey
	for _, rawPK := range []string{"", "a|b|c", "a|b|c|d|e", "a|b|/abs|d", "a|b|../x|d", `a|b|dir\file|d`, "a||c|d"} {
		if _, _, _, _, err := PrimaryKey(rawPK).Parse(); err == nil {
			t.Fatalf("PrimaryKey(%q).Parse() expected error, got nil", rawPK)
		}
		b, _ := json.Marshal(rawPK)
		var out PrimaryKey
		if err := json.Unmarshal(b, &out); err == nil {
			t.Fatalf("json.Unmarshal(%q) into PrimaryKey expected error, got nil", rawPK)
		}
	}
	var nullPK PrimaryKey
	if err := json.Unmarshal([]byte("null"), &nullPK); err == nil {
		t.Fatal("json.Unmarshal(null) into PrimaryKey expected error, got nil")
	}
}

func TestNormalizeSnippetAndDetailHash(t *testing.T) {
	base := `uses:   actions/checkout@v3
run: echo "hello   world"`

	variants := []struct {
		name    string
		snippet string
	}{
		{
			name:    "identical",
			snippet: base,
		},
		{
			name: "CRLF line endings and blank lines",
			snippet: "\r\n   \r\n" +
				"  uses:   actions/checkout@v3  \r\n" +
				"\t\r\n" +
				"  run:\techo \"hello   world\"\t\r\n\r\n",
		},
		{
			name: "indentation shifts and full-line comments",
			snippet: `
				# leading security comment
				// C-style comment
				    uses:     actions/checkout@v3
				# another comment
				    run:   echo   "hello   world"
			`,
		},
	}

	baseHash := ComputeDetailHash(base)
	if _, err := ParseDetailHash(string(baseHash)); err != nil {
		t.Fatalf("ComputeDetailHash produced invalid hash %q: %v", baseHash, err)
	}

	for _, tc := range variants {
		t.Run("invariant_"+tc.name, func(t *testing.T) {
			got := ComputeDetailHash(tc.snippet)
			if got != baseHash {
				t.Fatalf("DetailHash mismatch:\ngot:  %s (norm=%q)\nwant: %s (norm=%q)", got, NormalizeSnippet(tc.snippet), baseHash, NormalizeSnippet(base))
			}
		})
	}

	// Prove quoted whitespace is preserved and code changes produce distinct DetailHash.
	changedVersion := `uses: actions/checkout@v4
run: echo "hello   world"`
	if ComputeDetailHash(changedVersion) == baseHash {
		t.Fatal("expected distinct DetailHash when @v3 changes to @v4")
	}

	changedQuotedSpaces := `uses: actions/checkout@v3
run: echo "hello world"`
	if ComputeDetailHash(changedQuotedSpaces) == baseHash {
		t.Fatal("expected distinct DetailHash when whitespace inside quotes changes")
	}
}

func TestParseDetailHashAndJSON(t *testing.T) {
	valid := strings.Repeat("a", 64)
	if got, err := ParseDetailHash(valid); err != nil || got != DetailHash(valid) {
		t.Fatalf("ParseDetailHash(valid) = (%q, %v), want (%q, nil)", got, err, valid)
	}

	invalid := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		" " + strings.Repeat("a", 63),
		strings.Repeat("a", 63) + "\n",
	}
	for _, bad := range invalid {
		if _, err := ParseDetailHash(bad); err == nil {
			t.Fatalf("ParseDetailHash(%q) expected error, got nil", bad)
		}
		b, _ := json.Marshal(bad)
		var out DetailHash
		if err := json.Unmarshal(b, &out); err == nil {
			t.Fatalf("json.Unmarshal(%q) into DetailHash expected error, got nil", bad)
		}
	}

	var nullDH DetailHash
	if err := json.Unmarshal([]byte("null"), &nullDH); err == nil {
		t.Fatal("json.Unmarshal(null) into DetailHash expected error, got nil")
	}
}

func TestFindingValidateAndCompare(t *testing.T) {
	pk, err := NewPrimaryKey("semgrep", "go.sql.sqli", "internal/db/query.go", "func.ExecQuery")
	if err != nil {
		t.Fatal(err)
	}
	dh := ComputeDetailHash("db.Exec(query)")

	validFinding := Finding{
		Tool:       "semgrep",
		RuleID:     "go.sql.sqli",
		File:       "internal/db/query.go",
		Anchor:     "func.ExecQuery",
		PrimaryKey: pk,
		DetailHash: dh,
		Severity:   SeverityHigh,
		Message:    "SQL injection",
		Span:       SourceSpan{StartLine: 42, StartCol: 3, EndLine: 42, EndCol: 18},
	}

	if err := validFinding.Validate(); err != nil {
		t.Fatalf("validFinding.Validate() unexpected error: %v", err)
	}

	// Zero span is permitted on Validate()
	zeroSpanFinding := validFinding
	zeroSpanFinding.Span = ZeroSpan()
	if err := zeroSpanFinding.Validate(); err != nil {
		t.Fatalf("zeroSpanFinding.Validate() unexpected error: %v", err)
	}

	// Mismatched fields fail closed
	badCases := []struct {
		name   string
		mutate func(*Finding)
	}{
		{name: "mismatched tool", mutate: func(f *Finding) { f.Tool = "gosec" }},
		{name: "mismatched rule", mutate: func(f *Finding) { f.RuleID = "other" }},
		{name: "mismatched file", mutate: func(f *Finding) { f.File = "other.go" }},
		{name: "mismatched anchor", mutate: func(f *Finding) { f.Anchor = "other" }},
		{name: "invalid severity", mutate: func(f *Finding) { f.Severity = Severity("urgent") }},
		{name: "invalid detail hash", mutate: func(f *Finding) { f.DetailHash = DetailHash("bad") }},
		{name: "invalid primary key", mutate: func(f *Finding) { f.PrimaryKey = PrimaryKey("bad") }},
		{name: "invalid non-zero span", mutate: func(f *Finding) { f.Span = SourceSpan{StartLine: 10, EndLine: 5} }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			f := validFinding
			tc.mutate(&f)
			if err := f.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s, got nil", tc.name)
			}
		})
	}

	// Deterministic sorting
	pk2, _ := NewPrimaryKey("semgrep", "go.xss", "internal/web/render.go", "func.Render")
	fA := validFinding
	fB := validFinding
	fB.Span = SourceSpan{StartLine: 50, StartCol: 1}
	fC := validFinding
	fC.Severity = SeverityCritical
	fD := validFinding
	fD.PrimaryKey = pk2
	fD.File = "internal/web/render.go"
	fD.RuleID = "go.xss"
	fD.Anchor = "func.Render"

	list := []Finding{fD, fB, fA, fC}
	slices.SortFunc(list, CompareFindings)

	// Expected order: fC (same pk/dh/span as fA, but Critical > High), fA, fB (later span), fD (later pk)
	if list[0].Severity != SeverityCritical || list[1].Span.StartLine != 42 || list[2].Span.StartLine != 50 || list[3].PrimaryKey != pk2 {
		t.Fatalf("unexpected CompareFindings order: %+v", list)
	}
}

func TestBaselineEntryValidateCompareAndCanonicalJSON(t *testing.T) {
	pk1, _ := NewPrimaryKey("gitleaks", "aws-access-key", "config/dev.env", "line.1")
	pk2, _ := NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.test")
	dh1 := ComputeDetailHash("AWS_KEY=123")
	dh2 := ComputeDetailHash("uses: actions/checkout@v3")

	valid := BaselineEntry{
		PrimaryKey: pk1,
		Tool:       "gitleaks",
		RuleID:     "aws-access-key",
		File:       "config/dev.env",
		Anchor:     "line.1",
		DetailHash: dh1,
		Count:      2,
		Severity:   SeverityCritical,
		FirstSeen:  "2026-01-10T08:00:00Z",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid.Validate() unexpected error: %v", err)
	}

	invalidCases := []struct {
		name   string
		mutate func(*BaselineEntry)
	}{
		{name: "count zero", mutate: func(e *BaselineEntry) { e.Count = 0 }},
		{name: "count negative", mutate: func(e *BaselineEntry) { e.Count = -1 }},
		{name: "mismatched field", mutate: func(e *BaselineEntry) { e.Tool = "other" }},
		{name: "invalid detail hash", mutate: func(e *BaselineEntry) { e.DetailHash = "short" }},
		{name: "invalid severity", mutate: func(e *BaselineEntry) { e.Severity = Severity("bogus") }},
		{name: "empty first_seen", mutate: func(e *BaselineEntry) { e.FirstSeen = "" }},
		{name: "non-RFC3339 first_seen", mutate: func(e *BaselineEntry) { e.FirstSeen = "2026-01-10" }},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			e := valid
			tc.mutate(&e)
			if err := e.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s, got nil", tc.name)
			}
		})
	}

	e2 := BaselineEntry{
		PrimaryKey: pk2,
		Tool:       "zizmor",
		RuleID:     "unpinned-uses",
		File:       ".github/workflows/ci.yml",
		Anchor:     "jobs.test",
		DetailHash: dh2,
		Count:      1,
		FirstSeen:  "2026-01-10T08:00:00Z",
	}
	entries := []BaselineEntry{e2, valid}
	slices.SortFunc(entries, CompareBaselineEntries)
	if entries[0].PrimaryKey != pk1 || entries[1].PrimaryKey != pk2 {
		t.Fatalf("unexpected CompareBaselineEntries order: %+v", entries)
	}

	// CanonicalJSON must not escape '<', '>', '&' and must not end in '\n'
	raw, err := CanonicalJSON(map[string]string{"expr": "a < b && c > d"})
	if err != nil {
		t.Fatalf("CanonicalJSON() unexpected error: %v", err)
	}
	if strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("CanonicalJSON() must not have trailing newline: %q", string(raw))
	}
	if string(raw) != `{"expr":"a < b && c > d"}` {
		t.Fatalf("CanonicalJSON() = %s, want unescaped HTML", string(raw))
	}
}
