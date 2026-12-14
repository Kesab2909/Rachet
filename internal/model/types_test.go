package model

import (
	"encoding/json"
	"math"
	"testing"

	"gopkg.in/yaml.v3"
)

var hostileStrings = []string{
	"",
	" ",
	"\t",
	"\n",
	"\r\n",
	"\x00",
	"shadow\x00",
	" shadow",
	"shadow ",
	"SHADOW",
	"Shadow",
	"'; DROP TABLE findings;--",
	"$(rm -rf /)",
	"`id`",
	"unknown",
}

func TestExitCodeValidationAndLabels(t *testing.T) {
	tests := []struct {
		code      int
		wantValid bool
		wantLabel string
	}{
		{0, true, "pass"},
		{1, true, "regressions"},
		{2, true, "integrity_fail"},
		{3, true, "scanner_error"},
		{4, true, "config_error"},
		{5, true, "internal_error"},
		{-1, false, "unknown"},
		{6, false, "unknown"},
		{99, false, "unknown"},
	}

	for _, tc := range tests {
		ec := ExitCode(tc.code)
		if ec.IsValid() != tc.wantValid {
			t.Errorf("ExitCode(%d).IsValid() = %v, want %v", tc.code, ec.IsValid(), tc.wantValid)
		}
		if ec.Int() != tc.code {
			t.Errorf("ExitCode(%d).Int() = %d, want %d", tc.code, ec.Int(), tc.code)
		}
		if ec.String() != tc.wantLabel {
			t.Errorf("ExitCode(%d).String() = %q, want %q", tc.code, ec.String(), tc.wantLabel)
		}

		parsed, err := ParseExitCode(tc.code)
		if tc.wantValid {
			if err != nil {
				t.Errorf("ParseExitCode(%d) unexpected error: %v", tc.code, err)
			}
			if parsed != ec {
				t.Errorf("ParseExitCode(%d) = %v, want %v", tc.code, parsed, ec)
			}
		} else if err == nil {
			t.Errorf("ParseExitCode(%d) expected error, got nil", tc.code)
		}
	}
}

func TestCombineExitCodesPrecedence(t *testing.T) {
	tests := []struct {
		name  string
		codes []ExitCode
		want  ExitCode
	}{
		{
			name:  "empty defaults to pass",
			codes: nil,
			want:  ExitPass,
		},
		{
			name:  "all pass",
			codes: []ExitCode{ExitPass, ExitPass},
			want:  ExitPass,
		},
		{
			name:  "regressions beats pass",
			codes: []ExitCode{ExitPass, ExitRegressions},
			want:  ExitRegressions,
		},
		{
			name:  "scanner error beats regressions",
			codes: []ExitCode{ExitRegressions, ExitScannerError, ExitPass},
			want:  ExitScannerError,
		},
		{
			name:  "integrity fail (2) beats scanner error (3)",
			codes: []ExitCode{ExitScannerError, ExitIntegrityFail, ExitRegressions},
			want:  ExitIntegrityFail,
		},
		{
			name:  "config error (4) beats integrity fail (2) and scanner error (3)",
			codes: []ExitCode{ExitIntegrityFail, ExitConfigError, ExitScannerError},
			want:  ExitConfigError,
		},
		{
			name:  "internal error (5) beats all valid codes",
			codes: []ExitCode{ExitConfigError, ExitIntegrityFail, ExitScannerError, ExitRegressions, ExitInternalError},
			want:  ExitInternalError,
		},
		{
			name:  "invalid negative code promotes to internal error",
			codes: []ExitCode{ExitPass, ExitCode(-1)},
			want:  ExitInternalError,
		},
		{
			name:  "invalid high code promotes to internal error",
			codes: []ExitCode{ExitRegressions, ExitCode(42)},
			want:  ExitInternalError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CombineExitCodes(tc.codes...); got != tc.want {
				t.Fatalf("CombineExitCodes(%v) = %v, want %v", tc.codes, got, tc.want)
			}
		})
	}
}

func TestStringEnumsParseAndCodec(t *testing.T) {
	t.Run("Mode", func(t *testing.T) {
		testEnumSuite(t, []Mode{ModeShadow, ModeWarn, ModeEnforce}, ParseMode, Mode("invalid"))
	})
	t.Run("Scope", func(t *testing.T) {
		testEnumSuite(t, []Scope{ScopeChanged, ScopeFull}, ParseScope, Scope("invalid"))
	})
	t.Run("Severity", func(t *testing.T) {
		testEnumSuite(t, []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}, ParseSeverity, Severity("invalid"))
	})
	t.Run("Classification", func(t *testing.T) {
		testEnumSuite(t, []Classification{ClassLegacy, ClassLegacyModified, ClassNew, ClassResolved, ClassWaived}, ParseClassification, Classification("invalid"))
	})
	t.Run("DebtDisposition", func(t *testing.T) {
		testEnumSuite(t, []DebtDisposition{DispositionFixed, DispositionRemoved, DispositionExcluded}, ParseDebtDisposition, DebtDisposition("invalid"))
	})
	t.Run("ScannerStatus", func(t *testing.T) {
		testEnumSuite(t, []ScannerStatus{ScannerOK, ScannerDegraded, ScannerFailed, ScannerSkipped}, ParseScannerStatus, ScannerStatus("invalid"))
	})
}

type enumConstraint[T ~string] interface {
	~string
	IsValid() bool
	String() string
	MarshalJSON() ([]byte, error)
	MarshalYAML() (any, error)
}

func testEnumSuite[T enumConstraint[T]](
	t *testing.T,
	validValues []T,
	parse func(string) (T, error),
	invalidVal T,
) {
	t.Helper()

	for _, v := range validValues {
		if !v.IsValid() {
			t.Fatalf("expected %q to be valid", v)
		}
		if v.String() != string(v) {
			t.Fatalf("String() = %q, want %q", v.String(), string(v))
		}
		parsed, err := parse(string(v))
		if err != nil {
			t.Fatalf("parse(%q) unexpected error: %v", v, err)
		}
		if parsed != v {
			t.Fatalf("parse(%q) = %q, want %q", v, parsed, v)
		}

		// JSON round-trip
		jBytes, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("json.Marshal(%q) unexpected error: %v", v, err)
		}
		var jOut T
		if err := json.Unmarshal(jBytes, &jOut); err != nil {
			t.Fatalf("json.Unmarshal(%s) unexpected error: %v", string(jBytes), err)
		}
		if jOut != v {
			t.Fatalf("JSON round-trip = %q, want %q", jOut, v)
		}

		// YAML round-trip
		yBytes, err := yaml.Marshal(v)
		if err != nil {
			t.Fatalf("yaml.Marshal(%q) unexpected error: %v", v, err)
		}
		var yOut T
		if err := yaml.Unmarshal(yBytes, &yOut); err != nil {
			t.Fatalf("yaml.Unmarshal(%s) unexpected error: %v", string(yBytes), err)
		}
		if yOut != v {
			t.Fatalf("YAML round-trip = %q, want %q", yOut, v)
		}
	}

	// Hostile / invalid string inputs
	for _, bad := range hostileStrings {
		if _, err := parse(bad); err == nil {
			t.Fatalf("parse(%q) expected error, got nil", bad)
		}
		if T(bad).IsValid() {
			t.Fatalf("T(%q).IsValid() = true, want false", bad)
		}

		badJSON, _ := json.Marshal(bad)
		var jOut T
		if err := json.Unmarshal(badJSON, &jOut); err == nil {
			t.Fatalf("json.Unmarshal(%s) expected error, got nil", string(badJSON))
		}

		badYAML, _ := yaml.Marshal(bad)
		var yOut T
		if err := yaml.Unmarshal(badYAML, &yOut); err == nil {
			t.Fatalf("yaml.Unmarshal(%s) expected error, got nil", string(badYAML))
		}
	}

	// Non-string JSON inputs must fail closed
	for _, rawJSON := range []string{`null`, `123`, `true`, `{}`, `[]`, `""`} {
		var jOut T
		if err := json.Unmarshal([]byte(rawJSON), &jOut); err == nil {
			t.Fatalf("json.Unmarshal(%s) expected error, got nil", rawJSON)
		}
	}

	// Non-string YAML inputs must fail closed (note yaml.v3 skips UnmarshalYAML on top-level null, leaving zero value)
	for _, rawYAML := range []string{"123\n", "true\n", "{}\n", "[]\n", "\"\"\n"} {
		var yOut T
		if err := yaml.Unmarshal([]byte(rawYAML), &yOut); err == nil {
			t.Fatalf("yaml.Unmarshal(%q) expected error, got nil", rawYAML)
		}
	}
	{
		var yOut T
		err := yaml.Unmarshal([]byte("null\n"), &yOut)
		if err == nil && yOut.IsValid() {
			t.Fatalf("yaml.Unmarshal(\"null\\n\") produced valid enum %q", yOut)
		}
	}

	// Marshaling an invalid enum must fail closed
	if _, err := invalidVal.MarshalJSON(); err == nil {
		t.Fatalf("invalidVal.MarshalJSON() expected error, got nil")
	}
	if _, err := invalidVal.MarshalYAML(); err == nil {
		t.Fatalf("invalidVal.MarshalYAML() expected error, got nil")
	}
}

func TestSeverityRankingAndThresholds(t *testing.T) {
	rankTests := []struct {
		sev      Severity
		wantRank int
	}{
		{SeverityCritical, 5},
		{SeverityHigh, 4},
		{SeverityMedium, 3},
		{SeverityLow, 2},
		{SeverityInfo, 1},
		{Severity("bogus"), 0},
		{Severity(""), 0},
	}

	for _, tc := range rankTests {
		if got := tc.sev.Rank(); got != tc.wantRank {
			t.Errorf("Severity(%q).Rank() = %d, want %d", tc.sev, got, tc.wantRank)
		}
	}

	thresholdTests := []struct {
		sev       Severity
		threshold Severity
		want      bool
		wantErr   bool
	}{
		{SeverityCritical, SeverityHigh, true, false},
		{SeverityHigh, SeverityHigh, true, false},
		{SeverityMedium, SeverityHigh, false, false},
		{SeverityInfo, SeverityInfo, true, false},
		{Severity("invalid"), SeverityLow, false, true},
		{SeverityHigh, Severity("invalid"), false, true},
	}

	for _, tc := range thresholdTests {
		if got := tc.sev.MeetsThreshold(tc.threshold); got != tc.want {
			t.Errorf("(%q).MeetsThreshold(%q) = %v, want %v", tc.sev, tc.threshold, got, tc.want)
		}
		gotChecked, err := tc.sev.MeetsThresholdChecked(tc.threshold)
		if (err != nil) != tc.wantErr {
			t.Errorf("(%q).MeetsThresholdChecked(%q) err = %v, wantErr %v", tc.sev, tc.threshold, err, tc.wantErr)
		}
		if err == nil && gotChecked != tc.want {
			t.Errorf("(%q).MeetsThresholdChecked(%q) = %v, want %v", tc.sev, tc.threshold, gotChecked, tc.want)
		}
	}

	escalatedTests := []struct {
		sev      Severity
		baseline Severity
		want     bool
		wantErr  bool
	}{
		{SeverityCritical, SeverityHigh, true, false},
		{SeverityHigh, SeverityHigh, false, false},
		{SeverityLow, SeverityMedium, false, false},
		{Severity("bad"), SeverityLow, false, true},
		{SeverityHigh, Severity("bad"), false, true},
	}

	for _, tc := range escalatedTests {
		got, err := tc.sev.EscalatedOver(tc.baseline)
		if (err != nil) != tc.wantErr {
			t.Errorf("(%q).EscalatedOver(%q) err = %v, wantErr %v", tc.sev, tc.baseline, err, tc.wantErr)
		}
		if err == nil && got != tc.want {
			t.Errorf("(%q).EscalatedOver(%q) = %v, want %v", tc.sev, tc.baseline, got, tc.want)
		}
	}
}

func TestNormalizeSARIFLevel(t *testing.T) {
	f := func(v float64) *float64 { return &v }

	tests := []struct {
		name  string
		level string
		score *float64
		want  Severity
	}{
		{name: "score 10.0", level: "warning", score: f(10.0), want: SeverityCritical},
		{name: "score 9.0 boundary", level: "note", score: f(9.0), want: SeverityCritical},
		{name: "score 8.9", level: "error", score: f(8.9), want: SeverityHigh},
		{name: "score 7.0 boundary", level: "note", score: f(7.0), want: SeverityHigh},
		{name: "score 6.9", level: "error", score: f(6.9), want: SeverityMedium},
		{name: "score 4.0 boundary", level: "none", score: f(4.0), want: SeverityMedium},
		{name: "score 3.9", level: "error", score: f(3.9), want: SeverityLow},
		{name: "score 0.1", level: "none", score: f(0.1), want: SeverityLow},
		{name: "score 0.0 boundary", level: "error", score: f(0.0), want: SeverityInfo},
		{name: "negative score falls back to level", level: "error", score: f(-1.0), want: SeverityHigh},
		{name: "NaN score falls back to level", level: "warning", score: f(math.NaN()), want: SeverityMedium},
		{name: "Inf score falls back to level", level: "note", score: f(math.Inf(1)), want: SeverityLow},
		{name: "SARIF error", level: "error", score: nil, want: SeverityHigh},
		{name: "SARIF warning", level: "WARNING", score: nil, want: SeverityMedium},
		{name: "SARIF note", level: " note ", score: nil, want: SeverityLow},
		{name: "SARIF none", level: "none", score: nil, want: SeverityInfo},
		{name: "SARIF unknown", level: "other", score: nil, want: SeverityInfo},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeSARIFLevel(tc.level, tc.score); got != tc.want {
				t.Fatalf("NormalizeSARIFLevel(%q, %v) = %q, want %q", tc.level, tc.score, got, tc.want)
			}
		})
	}
}

func TestClassificationIsBlocking(t *testing.T) {
	tests := []struct {
		name      string
		class     Classification
		mode      Mode
		sev       Severity
		failOn    Severity
		escalated bool
		want      bool
		wantErr   bool
	}{
		// Non-blocking classifications regardless of mode/severity
		{name: "legacy never blocks", class: ClassLegacy, mode: ModeEnforce, sev: SeverityCritical, failOn: SeverityInfo, escalated: true, want: false},
		{name: "resolved never blocks", class: ClassResolved, mode: ModeEnforce, sev: SeverityCritical, failOn: SeverityInfo, escalated: true, want: false},
		{name: "waived never blocks", class: ClassWaived, mode: ModeEnforce, sev: SeverityCritical, failOn: SeverityInfo, escalated: true, want: false},

		// ClassNew across modes and thresholds
		{name: "new in shadow does not block", class: ClassNew, mode: ModeShadow, sev: SeverityCritical, failOn: SeverityInfo, want: false},
		{name: "new in warn does not block", class: ClassNew, mode: ModeWarn, sev: SeverityCritical, failOn: SeverityInfo, want: false},
		{name: "new in enforce below failOn does not block", class: ClassNew, mode: ModeEnforce, sev: SeverityLow, failOn: SeverityMedium, want: false},
		{name: "new in enforce at failOn blocks", class: ClassNew, mode: ModeEnforce, sev: SeverityMedium, failOn: SeverityMedium, want: true},
		{name: "new in enforce above failOn blocks", class: ClassNew, mode: ModeEnforce, sev: SeverityCritical, failOn: SeverityHigh, want: true},

		// ClassLegacyModified across modes, escalation, and thresholds
		{name: "legacy-modified in shadow does not block", class: ClassLegacyModified, mode: ModeShadow, sev: SeverityCritical, failOn: SeverityInfo, escalated: true, want: false},
		{name: "legacy-modified in warn does not block", class: ClassLegacyModified, mode: ModeWarn, sev: SeverityCritical, failOn: SeverityInfo, escalated: true, want: false},
		{name: "legacy-modified in enforce without escalation does not block", class: ClassLegacyModified, mode: ModeEnforce, sev: SeverityCritical, failOn: SeverityInfo, escalated: false, want: false},
		{name: "legacy-modified in enforce with escalation below failOn does not block", class: ClassLegacyModified, mode: ModeEnforce, sev: SeverityLow, failOn: SeverityHigh, escalated: true, want: false},
		{name: "legacy-modified in enforce with escalation at failOn blocks", class: ClassLegacyModified, mode: ModeEnforce, sev: SeverityHigh, failOn: SeverityHigh, escalated: true, want: true},
		{name: "legacy-modified in enforce with escalation above failOn blocks", class: ClassLegacyModified, mode: ModeEnforce, sev: SeverityCritical, failOn: SeverityMedium, escalated: true, want: true},

		// Invalid inputs fail closed with error
		{name: "invalid classification", class: Classification("bad"), mode: ModeEnforce, sev: SeverityHigh, failOn: SeverityMedium, wantErr: true},
		{name: "invalid mode", class: ClassNew, mode: Mode("bad"), sev: SeverityHigh, failOn: SeverityMedium, wantErr: true},
		{name: "invalid severity", class: ClassNew, mode: ModeEnforce, sev: Severity("bad"), failOn: SeverityMedium, wantErr: true},
		{name: "invalid failOn", class: ClassNew, mode: ModeEnforce, sev: SeverityHigh, failOn: Severity("bad"), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.class.IsBlocking(tc.mode, tc.sev, tc.failOn, tc.escalated)
			if (err != nil) != tc.wantErr {
				t.Fatalf("IsBlocking() err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Fatalf("IsBlocking() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDebtDispositionAndScannerStatusGuards(t *testing.T) {
	dispositions := []struct {
		d    DebtDisposition
		want bool
	}{
		{DispositionFixed, true},
		{DispositionRemoved, false},
		{DispositionExcluded, false},
		{DebtDisposition("invalid"), false},
	}
	for _, tc := range dispositions {
		if got := tc.d.CountsAsRemediation(); got != tc.want {
			t.Errorf("DebtDisposition(%q).CountsAsRemediation() = %v, want %v", tc.d, got, tc.want)
		}
	}

	statuses := []struct {
		s    ScannerStatus
		want bool
	}{
		{ScannerOK, true},
		{ScannerDegraded, false},
		{ScannerFailed, false},
		{ScannerSkipped, false},
		{ScannerStatus("invalid"), false},
	}
	for _, tc := range statuses {
		if got := tc.s.AllowsDebtResolution(); got != tc.want {
			t.Errorf("ScannerStatus(%q).AllowsDebtResolution() = %v, want %v", tc.s, got, tc.want)
		}
	}
}
