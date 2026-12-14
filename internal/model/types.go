package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExitCode represents a deterministic Ratchet CLI exit code.
type ExitCode int

const (
	// ExitPass indicates a clean PR, shadow mode, warn mode, or degraded non-enforce scanner.
	ExitPass ExitCode = 0
	// ExitRegressions indicates blocking net-new regressions, expired waivers, or blocked inline suppressions.
	ExitRegressions ExitCode = 1
	// ExitIntegrityFail indicates a baseline, waiver, or policy integrity failure.
	ExitIntegrityFail ExitCode = 2
	// ExitScannerError indicates a scanner or ingestion error for an enforce-mode tool.
	ExitScannerError ExitCode = 3
	// ExitConfigError indicates a configuration error in .ratchet.yml or CLI flags.
	ExitConfigError ExitCode = 4
	// ExitInternalError indicates an internal unexpected error.
	ExitInternalError ExitCode = 5
)

var exitCodeLabels = map[ExitCode]string{
	ExitPass:          "pass",
	ExitRegressions:   "regressions",
	ExitIntegrityFail: "integrity_fail",
	ExitScannerError:  "scanner_error",
	ExitConfigError:   "config_error",
	ExitInternalError: "internal_error",
}

var exitCodePrecedence = map[ExitCode]int{
	ExitPass:          0,
	ExitRegressions:   1,
	ExitScannerError:  2,
	ExitIntegrityFail: 3,
	ExitConfigError:   4,
	ExitInternalError: 5,
}

// IsValid reports whether e is one of the 6 canonical exit codes (0..5).
func (e ExitCode) IsValid() bool {
	return e >= ExitPass && e <= ExitInternalError
}

// Int returns the underlying integer exit code.
func (e ExitCode) Int() int {
	return int(e)
}

// String returns a human-readable label for the exit code, or "unknown" if invalid.
func (e ExitCode) String() string {
	if label, ok := exitCodeLabels[e]; ok {
		return label
	}
	return "unknown"
}

// ParseExitCode validates an integer exit code and fails closed if outside 0..5.
func ParseExitCode(code int) (ExitCode, error) {
	ec := ExitCode(code)
	if !ec.IsValid() {
		return 0, fmt.Errorf("invalid exit code: %d", code)
	}
	return ec, nil
}

// CombineExitCodes returns the highest-precedence exit code among codes.
// Precedence: ExitInternalError (5) > ExitConfigError (4) > ExitIntegrityFail (2) >
// ExitScannerError (3) > ExitRegressions (1) > ExitPass (0).
// Any invalid exit code promotes to ExitInternalError (5).
func CombineExitCodes(codes ...ExitCode) ExitCode {
	best := ExitPass
	bestRank := exitCodePrecedence[ExitPass]

	for _, c := range codes {
		if !c.IsValid() {
			return ExitInternalError
		}
		if rank := exitCodePrecedence[c]; rank > bestRank {
			best = c
			bestRank = rank
		}
	}
	return best
}

// Mode defines the enforcement mode of a policy or scanner rule.
type Mode string

const (
	ModeShadow  Mode = "shadow"
	ModeWarn    Mode = "warn"
	ModeEnforce Mode = "enforce"
)

// ParseMode parses a canonical Mode string, failing closed on invalid input.
func ParseMode(s string) (Mode, error) {
	m := Mode(s)
	if !m.IsValid() {
		return "", fmt.Errorf("invalid mode %q", s)
	}
	return m, nil
}

// IsValid reports whether m is a canonical Mode.
func (m Mode) IsValid() bool {
	switch m {
	case ModeShadow, ModeWarn, ModeEnforce:
		return true
	default:
		return false
	}
}

// String returns the string representation of Mode.
func (m Mode) String() string {
	return string(m)
}

// MarshalJSON encodes Mode as a JSON string, failing on invalid values.
func (m Mode) MarshalJSON() ([]byte, error) {
	return marshalEnumJSON("mode", m, m.IsValid())
}

// UnmarshalJSON decodes a JSON string into Mode with strict validation.
func (m *Mode) UnmarshalJSON(data []byte) error {
	return unmarshalEnumJSON("mode", data, ParseMode, m)
}

// MarshalYAML encodes Mode as a YAML scalar string, failing on invalid values.
func (m Mode) MarshalYAML() (any, error) {
	return marshalEnumYAML("mode", m, m.IsValid())
}

// UnmarshalYAML decodes a YAML string scalar into Mode with strict validation.
func (m *Mode) UnmarshalYAML(value *yaml.Node) error {
	return unmarshalEnumYAML("mode", value, ParseMode, m)
}

// Scope defines the scanning scope for baseline evaluation.
type Scope string

const (
	ScopeChanged Scope = "changed"
	ScopeFull    Scope = "full"
)

// ParseScope parses a canonical Scope string, failing closed on invalid input.
func ParseScope(s string) (Scope, error) {
	sc := Scope(s)
	if !sc.IsValid() {
		return "", fmt.Errorf("invalid scope %q", s)
	}
	return sc, nil
}

// IsValid reports whether s is a canonical Scope.
func (s Scope) IsValid() bool {
	switch s {
	case ScopeChanged, ScopeFull:
		return true
	default:
		return false
	}
}

// String returns the string representation of Scope.
func (s Scope) String() string {
	return string(s)
}

// MarshalJSON encodes Scope as a JSON string, failing on invalid values.
func (s Scope) MarshalJSON() ([]byte, error) {
	return marshalEnumJSON("scope", s, s.IsValid())
}

// UnmarshalJSON decodes a JSON string into Scope with strict validation.
func (s *Scope) UnmarshalJSON(data []byte) error {
	return unmarshalEnumJSON("scope", data, ParseScope, s)
}

// MarshalYAML encodes Scope as a YAML scalar string, failing on invalid values.
func (s Scope) MarshalYAML() (any, error) {
	return marshalEnumYAML("scope", s, s.IsValid())
}

// UnmarshalYAML decodes a YAML string scalar into Scope with strict validation.
func (s *Scope) UnmarshalYAML(value *yaml.Node) error {
	return unmarshalEnumYAML("scope", value, ParseScope, s)
}

// Severity represents normalized finding severity ordered from info (1) to critical (5).
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

var severityRanks = map[Severity]int{
	SeverityCritical: 5,
	SeverityHigh:     4,
	SeverityMedium:   3,
	SeverityLow:      2,
	SeverityInfo:     1,
}

// ParseSeverity parses a strict lowercase canonical Severity string.
func ParseSeverity(s string) (Severity, error) {
	sev := Severity(s)
	if !sev.IsValid() {
		return "", fmt.Errorf("invalid severity %q", s)
	}
	return sev, nil
}

// IsValid reports whether s is a canonical Severity.
func (s Severity) IsValid() bool {
	_, ok := severityRanks[s]
	return ok
}

// String returns the string representation of Severity.
func (s Severity) String() string {
	return string(s)
}

// Rank returns the numeric rank (1..5) for s, or 0 if invalid.
func (s Severity) Rank() int {
	return severityRanks[s]
}

// MeetsThreshold reports whether s and threshold are valid and s.Rank() >= threshold.Rank().
// Returns false if either severity is invalid.
func (s Severity) MeetsThreshold(threshold Severity) bool {
	ok, err := s.MeetsThresholdChecked(threshold)
	if err != nil {
		return false
	}
	return ok
}

// MeetsThresholdChecked reports whether s.Rank() >= threshold.Rank(), returning an error if either is invalid.
func (s Severity) MeetsThresholdChecked(threshold Severity) (bool, error) {
	if !s.IsValid() {
		return false, fmt.Errorf("invalid severity %q", s)
	}
	if !threshold.IsValid() {
		return false, fmt.Errorf("invalid threshold severity %q", threshold)
	}
	return s.Rank() >= threshold.Rank(), nil
}

// EscalatedOver reports whether s.Rank() > baseline.Rank(), returning an error if either is invalid.
func (s Severity) EscalatedOver(baseline Severity) (bool, error) {
	if !s.IsValid() {
		return false, fmt.Errorf("invalid severity %q", s)
	}
	if !baseline.IsValid() {
		return false, fmt.Errorf("invalid baseline severity %q", baseline)
	}
	return s.Rank() > baseline.Rank(), nil
}

// NormalizeSARIFLevel maps SARIF level and optional CVSS/security-severity numeric score
// to a canonical Severity. When securitySeverityScore is non-nil and finite >= 0, it takes precedence.
func NormalizeSARIFLevel(level string, securitySeverityScore *float64) Severity {
	if securitySeverityScore != nil {
		score := *securitySeverityScore
		if !math.IsNaN(score) && !math.IsInf(score, 0) && score >= 0 {
			switch {
			case score >= 9.0:
				return SeverityCritical
			case score >= 7.0:
				return SeverityHigh
			case score >= 4.0:
				return SeverityMedium
			case score > 0:
				return SeverityLow
			default:
				return SeverityInfo
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return SeverityHigh
	case "warning":
		return SeverityMedium
	case "note":
		return SeverityLow
	case "none":
		return SeverityInfo
	default:
		return SeverityInfo
	}
}

// MarshalJSON encodes Severity as a JSON string, failing on invalid values.
func (s Severity) MarshalJSON() ([]byte, error) {
	return marshalEnumJSON("severity", s, s.IsValid())
}

// UnmarshalJSON decodes a JSON string into Severity with strict validation.
func (s *Severity) UnmarshalJSON(data []byte) error {
	return unmarshalEnumJSON("severity", data, ParseSeverity, s)
}

// MarshalYAML encodes Severity as a YAML scalar string, failing on invalid values.
func (s Severity) MarshalYAML() (any, error) {
	return marshalEnumYAML("severity", s, s.IsValid())
}

// UnmarshalYAML decodes a YAML string scalar into Severity with strict validation.
func (s *Severity) UnmarshalYAML(value *yaml.Node) error {
	return unmarshalEnumYAML("severity", value, ParseSeverity, s)
}

// Classification describes how a finding relates to the baseline.
type Classification string

const (
	ClassLegacy         Classification = "legacy"
	ClassLegacyModified Classification = "legacy-modified"
	ClassNew            Classification = "new"
	ClassResolved       Classification = "resolved"
	ClassWaived         Classification = "waived"
)

// ParseClassification parses a canonical Classification string, failing closed on invalid input.
func ParseClassification(s string) (Classification, error) {
	c := Classification(s)
	if !c.IsValid() {
		return "", fmt.Errorf("invalid classification %q", s)
	}
	return c, nil
}

// IsValid reports whether c is a canonical Classification.
func (c Classification) IsValid() bool {
	switch c {
	case ClassLegacy, ClassLegacyModified, ClassNew, ClassResolved, ClassWaived:
		return true
	default:
		return false
	}
}

// String returns the string representation of Classification.
func (c Classification) String() string {
	return string(c)
}

// IsBlocking evaluates whether a finding with classification c blocks merge under the given policy parameters.
func (c Classification) IsBlocking(mode Mode, sev Severity, failOn Severity, severityEscalated bool) (bool, error) {
	if !c.IsValid() {
		return false, fmt.Errorf("invalid classification %q", c)
	}
	if !mode.IsValid() {
		return false, fmt.Errorf("invalid mode %q", mode)
	}
	if !sev.IsValid() {
		return false, fmt.Errorf("invalid severity %q", sev)
	}
	if !failOn.IsValid() {
		return false, fmt.Errorf("invalid failOn severity %q", failOn)
	}

	switch c {
	case ClassLegacy, ClassResolved, ClassWaived:
		return false, nil
	case ClassNew:
		if mode != ModeEnforce {
			return false, nil
		}
		return sev.MeetsThresholdChecked(failOn)
	case ClassLegacyModified:
		if mode != ModeEnforce || !severityEscalated {
			return false, nil
		}
		return sev.MeetsThresholdChecked(failOn)
	default:
		return false, fmt.Errorf("invalid classification %q", c)
	}
}

// MarshalJSON encodes Classification as a JSON string, failing on invalid values.
func (c Classification) MarshalJSON() ([]byte, error) {
	return marshalEnumJSON("classification", c, c.IsValid())
}

// UnmarshalJSON decodes a JSON string into Classification with strict validation.
func (c *Classification) UnmarshalJSON(data []byte) error {
	return unmarshalEnumJSON("classification", data, ParseClassification, c)
}

// MarshalYAML encodes Classification as a YAML scalar string, failing on invalid values.
func (c Classification) MarshalYAML() (any, error) {
	return marshalEnumYAML("classification", c, c.IsValid())
}

// UnmarshalYAML decodes a YAML string scalar into Classification with strict validation.
func (c *Classification) UnmarshalYAML(value *yaml.Node) error {
	return unmarshalEnumYAML("classification", value, ParseClassification, c)
}

// DebtDisposition partitions resolved baseline entries during full-scope burn-down accounting.
type DebtDisposition string

const (
	// DispositionFixed means the file still exists and was scanned, and the finding is gone.
	DispositionFixed DebtDisposition = "fixed"
	// DispositionRemoved means the file was deleted or renamed outside retention.
	DispositionRemoved DebtDisposition = "removed"
	// DispositionExcluded means the path newly matched an exclude glob in .ratchet.yml.
	DispositionExcluded DebtDisposition = "excluded"
)

// ParseDebtDisposition parses a canonical DebtDisposition string, failing closed on invalid input.
func ParseDebtDisposition(s string) (DebtDisposition, error) {
	d := DebtDisposition(s)
	if !d.IsValid() {
		return "", fmt.Errorf("invalid debt disposition %q", d)
	}
	return d, nil
}

// IsValid reports whether d is a canonical DebtDisposition.
func (d DebtDisposition) IsValid() bool {
	switch d {
	case DispositionFixed, DispositionRemoved, DispositionExcluded:
		return true
	default:
		return false
	}
}

// String returns the string representation of DebtDisposition.
func (d DebtDisposition) String() string {
	return string(d)
}

// CountsAsRemediation reports true only for DispositionFixed.
func (d DebtDisposition) CountsAsRemediation() bool {
	return d == DispositionFixed
}

// MarshalJSON encodes DebtDisposition as a JSON string, failing on invalid values.
func (d DebtDisposition) MarshalJSON() ([]byte, error) {
	return marshalEnumJSON("debt disposition", d, d.IsValid())
}

// UnmarshalJSON decodes a JSON string into DebtDisposition with strict validation.
func (d *DebtDisposition) UnmarshalJSON(data []byte) error {
	return unmarshalEnumJSON("debt disposition", data, ParseDebtDisposition, d)
}

// MarshalYAML encodes DebtDisposition as a YAML scalar string, failing on invalid values.
func (d DebtDisposition) MarshalYAML() (any, error) {
	return marshalEnumYAML("debt disposition", d, d.IsValid())
}

// UnmarshalYAML decodes a YAML string scalar into DebtDisposition with strict validation.
func (d *DebtDisposition) UnmarshalYAML(value *yaml.Node) error {
	return unmarshalEnumYAML("debt disposition", value, ParseDebtDisposition, d)
}

// ScannerStatus records the execution outcome of a security scanner.
type ScannerStatus string

const (
	ScannerOK       ScannerStatus = "ok"
	ScannerDegraded ScannerStatus = "degraded"
	ScannerFailed   ScannerStatus = "failed"
	ScannerSkipped  ScannerStatus = "skipped"
)

// ParseScannerStatus parses a canonical ScannerStatus string, failing closed on invalid input.
func ParseScannerStatus(s string) (ScannerStatus, error) {
	st := ScannerStatus(s)
	if !st.IsValid() {
		return "", fmt.Errorf("invalid scanner status %q", s)
	}
	return st, nil
}

// IsValid reports whether s is a canonical ScannerStatus.
func (s ScannerStatus) IsValid() bool {
	switch s {
	case ScannerOK, ScannerDegraded, ScannerFailed, ScannerSkipped:
		return true
	default:
		return false
	}
}

// String returns the string representation of ScannerStatus.
func (s ScannerStatus) String() string {
	return string(s)
}

// AllowsDebtResolution reports true only for ScannerOK, preventing failed/degraded/skipped
// scanners from marking baseline debt as resolved.
func (s ScannerStatus) AllowsDebtResolution() bool {
	return s == ScannerOK
}

// MarshalJSON encodes ScannerStatus as a JSON string, failing on invalid values.
func (s ScannerStatus) MarshalJSON() ([]byte, error) {
	return marshalEnumJSON("scanner status", s, s.IsValid())
}

// UnmarshalJSON decodes a JSON string into ScannerStatus with strict validation.
func (s *ScannerStatus) UnmarshalJSON(data []byte) error {
	return unmarshalEnumJSON("scanner status", data, ParseScannerStatus, s)
}

// MarshalYAML encodes ScannerStatus as a YAML scalar string, failing on invalid values.
func (s ScannerStatus) MarshalYAML() (any, error) {
	return marshalEnumYAML("scanner status", s, s.IsValid())
}

// UnmarshalYAML decodes a YAML string scalar into ScannerStatus with strict validation.
func (s *ScannerStatus) UnmarshalYAML(value *yaml.Node) error {
	return unmarshalEnumYAML("scanner status", value, ParseScannerStatus, s)
}

func marshalEnumJSON[T ~string](typeName string, val T, valid bool) ([]byte, error) {
	if !valid {
		return nil, fmt.Errorf("cannot marshal invalid %s %q", typeName, string(val))
	}
	return json.Marshal(string(val))
}

func unmarshalEnumJSON[T ~string](typeName string, data []byte, parse func(string) (T, error), dst *T) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("cannot unmarshal null into %s", typeName)
	}
	var raw string
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("invalid JSON for %s: %w", typeName, err)
	}
	parsed, err := parse(raw)
	if err != nil {
		return err
	}
	*dst = parsed
	return nil
}

func marshalEnumYAML[T ~string](typeName string, val T, valid bool) (any, error) {
	if !valid {
		return nil, fmt.Errorf("cannot marshal invalid %s %q", typeName, string(val))
	}
	return string(val), nil
}

func unmarshalEnumYAML[T ~string](typeName string, value *yaml.Node, parse func(string) (T, error), dst *T) error {
	if value == nil {
		return fmt.Errorf("cannot unmarshal nil YAML node into %s", typeName)
	}
	if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
		return fmt.Errorf("expected string YAML scalar for %s, got tag %q", typeName, value.Tag)
	}
	parsed, err := parse(value.Value)
	if err != nil {
		return err
	}
	*dst = parsed
	return nil
}
