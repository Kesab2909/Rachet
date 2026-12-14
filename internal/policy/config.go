package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/rules"
)

const (
	// DefaultPolicyPath is the canonical repository-relative path to .ratchet.yml.
	DefaultPolicyPath = ".ratchet.yml"
	// PolicySchemaVersion is the supported .ratchet.yml version.
	PolicySchemaVersion = 2
)

var (
	ErrInvalidPolicy        = errors.New("invalid ratchet policy configuration")
	ErrUnknownPolicyVersion = errors.New("unknown ratchet policy version")
)

// ExitCodeForError maps policy configuration errors to model.ExitConfigError (4).
func ExitCodeForError(err error) model.ExitCode {
	if err == nil {
		return model.ExitPass
	}
	return model.ExitConfigError
}

// LimitsConfig configures bounded ingestion ceilings in .ratchet.yml.
type LimitsConfig struct {
	MaxResults int `yaml:"max_results" json:"max_results"`
	MaxSARIFMB int `yaml:"max_sarif_mb" json:"max_sarif_mb"`
}

// ToolPolicy configures per-tool mode and date-scheduled enforcement transitions.
type ToolPolicy struct {
	Version     string     `yaml:"version,omitempty" json:"version,omitempty"`
	Mode        model.Mode `yaml:"mode,omitempty" json:"mode,omitempty"`
	WarnFrom    string     `yaml:"warn_from,omitempty" json:"warn_from,omitempty"`
	EnforceFrom string     `yaml:"enforce_from,omitempty" json:"enforce_from,omitempty"`
}

// SuppressionsPolicy configures inline suppression governance.
type SuppressionsPolicy struct {
	Mode   model.Mode `yaml:"mode" json:"mode"`
	MaxNew int        `yaml:"max_new" json:"max_new"`
}

// R001Policy configures built-in rule R001 (OIDC_MUTABLE_SUB).
type R001Policy struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// R004Policy configures built-in rule R004 (UNCONTAINED_AI_AGENT).
type R004Policy struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	Containment []string `yaml:"containment" json:"containment"`
}

// RulesPolicy configures Ratchet's optional built-in rule pack.
type RulesPolicy struct {
	R001 R001Policy `yaml:"R001" json:"R001"`
	R004 R004Policy `yaml:"R004" json:"R004"`
}

// AWSPolicy configures optional live AWS OIDC trust verification and S3 evidence uploads.
type AWSPolicy struct {
	Region          string   `yaml:"region,omitempty" json:"region,omitempty"`
	EvidenceBucket  string   `yaml:"evidence_bucket,omitempty" json:"evidence_bucket,omitempty"`
	VerifyOIDCRoles []string `yaml:"verify_oidc_roles,omitempty" json:"verify_oidc_roles,omitempty"`
	Require         bool     `yaml:"require,omitempty" json:"require,omitempty"`
}

// Policy represents the validated .ratchet.yml configuration.
type Policy struct {
	Version      int                   `yaml:"version" json:"version"`
	DefaultMode  model.Mode            `yaml:"default_mode" json:"default_mode"`
	FailOn       model.Severity        `yaml:"fail_on" json:"fail_on"`
	Scope        model.Scope           `yaml:"scope" json:"scope"`
	SARIFUpload  bool                  `yaml:"sarif_upload" json:"sarif_upload"`
	Limits       LimitsConfig          `yaml:"limits" json:"limits"`
	Exclude      []string              `yaml:"exclude" json:"exclude"`
	Tools        map[string]ToolPolicy `yaml:"tools" json:"tools"`
	Suppressions SuppressionsPolicy    `yaml:"suppressions" json:"suppressions"`
	Rules        RulesPolicy           `yaml:"rules" json:"rules"`
	AWS          AWSPolicy             `yaml:"aws,omitempty" json:"aws,omitempty"`
}

// DefaultPolicy returns safe baseline defaults for bootstrap/unconfigured runs.
func DefaultPolicy() Policy {
	return Policy{
		Version:     PolicySchemaVersion,
		DefaultMode: model.ModeShadow,
		FailOn:      model.SeverityHigh,
		Scope:       model.ScopeChanged,
		SARIFUpload: false,
		Limits: LimitsConfig{
			MaxResults: ingest.DefaultMaxResults,
			MaxSARIFMB: int(ingest.DefaultMaxSARIFBytes / (1024 * 1024)),
		},
		Exclude: []string{},
		Tools:   map[string]ToolPolicy{},
		Suppressions: SuppressionsPolicy{
			Mode:   model.ModeEnforce,
			MaxNew: 0,
		},
		Rules: RulesPolicy{
			R001: R001Policy{Enabled: false},
			R004: R004Policy{Enabled: false, Containment: []string{}},
		},
	}
}

type rawPolicy struct {
	Version      *int                  `yaml:"version"`
	DefaultMode  string                `yaml:"default_mode"`
	FailOn       string                `yaml:"fail_on"`
	Scope        string                `yaml:"scope"`
	SARIFUpload  bool                  `yaml:"sarif_upload"`
	Limits       rawLimitsConfig       `yaml:"limits"`
	Exclude      []string              `yaml:"exclude"`
	Tools        map[string]ToolPolicy `yaml:"tools"`
	Suppressions rawSuppressions       `yaml:"suppressions"`
	Rules        rawRulesPolicy        `yaml:"rules"`
	AWS          AWSPolicy             `yaml:"aws"`
}

type rawLimitsConfig struct {
	MaxResults *int `yaml:"max_results"`
	MaxSARIFMB *int `yaml:"max_sarif_mb"`
}

type rawSuppressions struct {
	Mode   string `yaml:"mode"`
	MaxNew *int   `yaml:"max_new"`
}

type rawRulesPolicy struct {
	R001 R001Policy `yaml:"R001"`
	R004 R004Policy `yaml:"R004"`
}

// ReadPolicyFile reads a .ratchet.yml file within MaxYAMLBytes and validates it.
func ReadPolicyFile(filePath string) (Policy, error) {
	data, err := ingest.ReadBoundedFile(filePath, ingest.MaxYAMLBytes)
	if err != nil {
		return Policy{}, err
	}
	return ParsePolicy(data)
}

// ParsePolicy strictly decodes and validates a .ratchet.yml YAML payload.
func ParsePolicy(raw []byte) (Policy, error) {
	bounded, err := ingest.ReadBounded(bytes.NewReader(raw), ingest.MaxYAMLBytes)
	if err != nil {
		return Policy{}, err
	}
	if len(bytes.TrimSpace(bounded)) == 0 {
		return Policy{}, fmt.Errorf("%w: empty policy document", ErrInvalidPolicy)
	}

	var rp rawPolicy
	dec := yaml.NewDecoder(bytes.NewReader(bounded))
	dec.KnownFields(true)
	if err := dec.Decode(&rp); err != nil {
		return Policy{}, fmt.Errorf("%w: YAML decode failed: %v", ErrInvalidPolicy, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Policy{}, fmt.Errorf("%w: unexpected trailing YAML document", ErrInvalidPolicy)
	}

	if rp.Version == nil {
		return Policy{}, fmt.Errorf("%w: missing required version field", ErrUnknownPolicyVersion)
	}
	if *rp.Version != PolicySchemaVersion {
		return Policy{}, fmt.Errorf("%w: unsupported version %d (expected %d)", ErrUnknownPolicyVersion, *rp.Version, PolicySchemaVersion)
	}

	p := DefaultPolicy()
	p.SARIFUpload = rp.SARIFUpload

	if rp.DefaultMode != "" {
		m, err := model.ParseMode(rp.DefaultMode)
		if err != nil {
			return Policy{}, fmt.Errorf("%w: default_mode: %v", ErrInvalidPolicy, err)
		}
		p.DefaultMode = m
	}

	if rp.FailOn != "" {
		sev, err := model.ParseSeverity(rp.FailOn)
		if err != nil {
			return Policy{}, fmt.Errorf("%w: fail_on: %v", ErrInvalidPolicy, err)
		}
		p.FailOn = sev
	}

	if rp.Scope != "" {
		sc, err := model.ParseScope(rp.Scope)
		if err != nil {
			return Policy{}, fmt.Errorf("%w: scope: %v", ErrInvalidPolicy, err)
		}
		p.Scope = sc
	}

	if rp.Limits.MaxResults != nil {
		if *rp.Limits.MaxResults <= 0 {
			return Policy{}, fmt.Errorf("%w: limits.max_results must be > 0, got %d", ingest.ErrInvalidLimitConfig, *rp.Limits.MaxResults)
		}
		p.Limits.MaxResults = *rp.Limits.MaxResults
	}
	if rp.Limits.MaxSARIFMB != nil {
		if *rp.Limits.MaxSARIFMB <= 0 {
			return Policy{}, fmt.Errorf("%w: limits.max_sarif_mb must be > 0, got %d", ingest.ErrInvalidLimitConfig, *rp.Limits.MaxSARIFMB)
		}
		p.Limits.MaxSARIFMB = *rp.Limits.MaxSARIFMB
	}
	if _, err := ingest.LimitsFromConfig(p.Limits.MaxSARIFMB, p.Limits.MaxResults); err != nil {
		return Policy{}, err
	}

	if rp.Suppressions.Mode != "" {
		sm, err := model.ParseMode(rp.Suppressions.Mode)
		if err != nil {
			return Policy{}, fmt.Errorf("%w: suppressions.mode: %v", ErrInvalidPolicy, err)
		}
		p.Suppressions.Mode = sm
	}
	if rp.Suppressions.MaxNew != nil {
		if *rp.Suppressions.MaxNew < 0 {
			return Policy{}, fmt.Errorf("%w: suppressions.max_new must be >= 0, got %d", ErrInvalidPolicy, *rp.Suppressions.MaxNew)
		}
		p.Suppressions.MaxNew = *rp.Suppressions.MaxNew
	}

	p.Rules.R001 = rp.Rules.R001
	p.Rules.R004.Enabled = rp.Rules.R004.Enabled
	containment := make([]string, 0, len(rp.Rules.R004.Containment))
	for _, c := range rp.Rules.R004.Containment {
		cleaned := ingest.SanitizeString(strings.TrimSpace(c), ingest.MaxStringLen)
		if cleaned != "" {
			containment = append(containment, cleaned)
		}
	}
	p.Rules.R004.Containment = containment

	p.AWS = AWSPolicy{
		Region:         ingest.SanitizeString(strings.TrimSpace(rp.AWS.Region), 128),
		EvidenceBucket: ingest.SanitizeString(strings.TrimSpace(rp.AWS.EvidenceBucket), 256),
		Require:        rp.AWS.Require,
	}
	if len(rp.AWS.VerifyOIDCRoles) > 0 {
		roles := make([]string, 0, len(rp.AWS.VerifyOIDCRoles))
		for _, r := range rp.AWS.VerifyOIDCRoles {
			cleaned := ingest.SanitizeString(strings.TrimSpace(r), 512)
			if cleaned != "" {
				roles = append(roles, cleaned)
			}
		}
		p.AWS.VerifyOIDCRoles = roles
	}

	excludes := make([]string, 0, len(rp.Exclude))
	for i, pat := range rp.Exclude {
		normPat, err := validateExcludePattern(pat)
		if err != nil {
			return Policy{}, fmt.Errorf("%w: exclude[%d]: %w", ErrInvalidPolicy, i, err)
		}
		excludes = append(excludes, normPat)
	}
	p.Exclude = excludes

	tools := make(map[string]ToolPolicy, len(rp.Tools))
	for rawName, tp := range rp.Tools {
		normName, err := normalizeToolKey(rawName)
		if err != nil {
			return Policy{}, fmt.Errorf("%w: tools[%q]: %v", ErrInvalidPolicy, rawName, err)
		}
		if _, dup := tools[normName]; dup {
			return Policy{}, fmt.Errorf("%w: duplicate tool key %q", ErrInvalidPolicy, normName)
		}

		mode := p.DefaultMode
		if tp.Mode != "" {
			parsedMode, err := model.ParseMode(string(tp.Mode))
			if err != nil {
				return Policy{}, fmt.Errorf("%w: tools.%s.mode: %v", ErrInvalidPolicy, normName, err)
			}
			mode = parsedMode
		}

		if tp.WarnFrom != "" {
			if err := validateUTCDate(tp.WarnFrom); err != nil {
				return Policy{}, fmt.Errorf("%w: tools.%s.warn_from: %v", ErrInvalidPolicy, normName, err)
			}
		}
		if tp.EnforceFrom != "" {
			if err := validateUTCDate(tp.EnforceFrom); err != nil {
				return Policy{}, fmt.Errorf("%w: tools.%s.enforce_from: %v", ErrInvalidPolicy, normName, err)
			}
		}
		if tp.WarnFrom != "" && tp.EnforceFrom != "" && tp.WarnFrom > tp.EnforceFrom {
			return Policy{}, fmt.Errorf("%w: tools.%s.warn_from (%s) > enforce_from (%s)", ErrInvalidPolicy, normName, tp.WarnFrom, tp.EnforceFrom)
		}

		tools[normName] = ToolPolicy{
			Version:     ingest.SanitizeString(strings.TrimSpace(tp.Version), ingest.MaxStringLen),
			Mode:        mode,
			WarnFrom:    tp.WarnFrom,
			EnforceFrom: tp.EnforceFrom,
		}
	}
	p.Tools = tools

	return p, nil
}

// ResolvedLimits returns validated ingestion Limits for this Policy.
func (p Policy) ResolvedLimits() (ingest.Limits, error) {
	return ingest.LimitsFromConfig(p.Limits.MaxSARIFMB, p.Limits.MaxResults)
}

// RulePackConfig converts policy.Rules into rules.RulePackConfig.
func (p Policy) RulePackConfig() rules.RulePackConfig {
	return rules.RulePackConfig{
		R001: rules.R001Config{Enabled: p.Rules.R001.Enabled},
		R004: rules.R004Config{
			Enabled:     p.Rules.R004.Enabled,
			Containment: append([]string(nil), p.Rules.R004.Containment...),
		},
	}
}

// EffectiveToolMode computes the effective enforcement mode for tool at nowUTC,
// applying warn_from and enforce_from date-scheduled promotions deterministically.
func (p Policy) EffectiveToolMode(tool string, nowUTC time.Time) (model.Mode, bool) {
	key := strings.ToLower(strings.TrimSpace(tool))
	baseMode := p.DefaultMode
	tp, ok := p.Tools[key]
	if ok && tp.Mode.IsValid() {
		baseMode = tp.Mode
	}

	today := nowUTC.UTC().Format("2006-01-02")
	effective := baseMode

	if ok && tp.WarnFrom != "" && today >= tp.WarnFrom && effective == model.ModeShadow {
		effective = model.ModeWarn
	}
	if ok && tp.EnforceFrom != "" && today >= tp.EnforceFrom && (effective == model.ModeShadow || effective == model.ModeWarn) {
		effective = model.ModeEnforce
	}

	return effective, effective != baseMode
}

// IsExcluded reports whether repoRelPath matches any configured exclude glob pattern.
func (p Policy) IsExcluded(repoRelPath string) bool {
	if len(p.Exclude) == 0 || repoRelPath == "" {
		return false
	}
	norm := strings.ReplaceAll(repoRelPath, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	if norm == "" || strings.HasPrefix(norm, "/") {
		return false
	}
	pathSegs := strings.Split(norm, "/")

	for _, pat := range p.Exclude {
		patSegs := strings.Split(pat, "/")
		if matchGlobSegments(patSegs, pathSegs) {
			return true
		}
	}
	return false
}

// CanonicalHash computes the deterministic 64-char lowercase SHA-256 hex digest of p.
func (p Policy) CanonicalHash() (string, error) {
	raw, err := model.CanonicalJSON(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func normalizeToolKey(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return "", fmt.Errorf("empty tool name")
	}
	for _, r := range norm {
		if r == '|' || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("forbidden character %q in tool name", r)
		}
	}
	return norm, nil
}

func validateUTCDate(s string) error {
	if len(s) != 10 {
		return fmt.Errorf("date %q must match YYYY-MM-DD", s)
	}
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return fmt.Errorf("invalid YYYY-MM-DD date %q: %v", s, err)
	}
	return nil
}

func validateExcludePattern(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty exclude pattern")
	}
	if len(raw) > ingest.MaxStringLen {
		return "", fmt.Errorf("exclude pattern exceeds %d bytes", ingest.MaxStringLen)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("exclude pattern contains control character")
		}
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("%w: leading '/' forbidden in exclude pattern %q", ingest.ErrPathTraversal, raw)
	}
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	segs := strings.Split(norm, "/")
	for _, seg := range segs {
		if seg == ".." {
			return "", fmt.Errorf("%w: '..' traversal forbidden in exclude pattern %q", ingest.ErrPathTraversal, raw)
		}
		if seg == "" {
			return "", fmt.Errorf("empty segment in exclude pattern %q", raw)
		}
		if seg != "**" {
			if _, err := path.Match(seg, "sample"); err != nil {
				return "", fmt.Errorf("malformed glob segment %q: %v", seg, err)
			}
		}
	}
	return norm, nil
}

func matchGlobSegments(patSegs, pathSegs []string) bool {
	if len(patSegs) == 0 {
		return len(pathSegs) == 0
	}
	if patSegs[0] == "**" {
		// '**' matches 0 or more path segments.
		if matchGlobSegments(patSegs[1:], pathSegs) {
			return true
		}
		if len(pathSegs) > 0 {
			return matchGlobSegments(patSegs, pathSegs[1:])
		}
		return false
	}
	if len(pathSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], pathSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchGlobSegments(patSegs[1:], pathSegs[1:])
}
