package ingest

import (
	"bytes"
	"fmt"
)

// DefaultExtractors returns a fresh map wiring all built-in tool AnchorExtractors.
func DefaultExtractors() map[string]AnchorExtractor {
	return map[string]AnchorExtractor{
		"zizmor":   NewZizmorExtractor(),
		"checkov":  NewCheckovExtractor(),
		"trivy":    NewTrivyExtractor(),
		"gitleaks": NewGitleaksExtractor(),
	}
}

// DefaultParseOptions constructs ParseOptions with DefaultExtractors() and validated Limits.
// When limits is zero-valued, DefaultLimits() is used.
func DefaultParseOptions(repoRoot string, limits Limits) ParseOptions {
	if limits == (Limits{}) {
		limits = DefaultLimits()
	}
	return ParseOptions{
		RepoRoot:   repoRoot,
		Limits:     limits,
		Extractors: DefaultExtractors(),
	}
}

// DefaultRegistry returns ParseOptions wired with all 4 built-in extractors and DefaultLimits().
func DefaultRegistry() ParseOptions {
	return DefaultParseOptions("", DefaultLimits())
}

// ParseAuto dispatches raw scanner output bytes to the appropriate parser based on formatHint.
// Supported formatHint values: "", "sarif", "checkov-json", "trivy-json", "gitleaks-json".
func ParseAuto(data []byte, formatHint string, opts ParseOptions) (ParsedSARIF, error) {
	if opts.Extractors == nil {
		opts.Extractors = DefaultExtractors()
	}

	r := bytes.NewReader(data)
	var (
		parsed *ParsedSARIF
		err    error
	)

	switch formatHint {
	case "", "sarif":
		parsed, err = ParseSARIF(r, opts)
	case "checkov-json":
		parsed, err = ParseCheckovJSON(r, opts)
	case "trivy-json":
		parsed, err = ParseTrivyJSON(r, opts)
	case "gitleaks-json":
		parsed, err = ParseGitleaksJSON(r, opts)
	default:
		return ParsedSARIF{}, fmt.Errorf("%w: %q", ErrUnsupportedFormat, formatHint)
	}

	if err != nil {
		return ParsedSARIF{}, err
	}
	if parsed == nil {
		return ParsedSARIF{}, nil
	}
	return *parsed, nil
}
