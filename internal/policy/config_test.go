package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestParsePolicyValidAndDefaults(t *testing.T) {
	t.Run("minimal policy inherits safe defaults", func(t *testing.T) {
		p, err := ParsePolicy([]byte("version: 2\n"))
		if err != nil {
			t.Fatalf("ParsePolicy(minimal) unexpected error: %v", err)
		}
		if p.DefaultMode != model.ModeShadow || p.FailOn != model.SeverityHigh || p.Scope != model.ScopeChanged {
			t.Fatalf("unexpected defaults: %+v", p)
		}
		if p.Limits.MaxResults != 25000 || p.Limits.MaxSARIFMB != 16 {
			t.Fatalf("unexpected default limits: %+v", p.Limits)
		}
		if p.Suppressions.Mode != model.ModeEnforce || p.Suppressions.MaxNew != 0 {
			t.Fatalf("unexpected default suppressions: %+v", p.Suppressions)
		}
		if p.Rules.R001.Enabled || p.Rules.R004.Enabled {
			t.Fatalf("expected built-in rules off by default: %+v", p.Rules)
		}
	})

	t.Run("full policy and ReadPolicyFile", func(t *testing.T) {
		fullYAML := `
version: 2
default_mode: warn
fail_on: medium
scope: full
sarif_upload: true
limits:
  max_results: 50000
  max_sarif_mb: 32
exclude:
  - vendor/**
  - "**/generated/**"
  - "**/*.tf"
tools:
  Zizmor:
    version: "1.11.0"
    mode: shadow
    warn_from: "2026-12-10"
    enforce_from: "2026-12-20"
  checkov:
    mode: enforce
suppressions:
  mode: enforce
  max_new: 2
rules:
  R001:
    enabled: true
  R004:
    enabled: true
    containment:
      - Kesab2909/cellblock-action
`
		path := filepath.Join(t.TempDir(), ".ratchet.yml")
		if err := os.WriteFile(path, []byte(fullYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		p, err := ReadPolicyFile(path)
		if err != nil {
			t.Fatalf("ReadPolicyFile() unexpected error: %v", err)
		}
		if p.DefaultMode != model.ModeWarn || p.FailOn != model.SeverityMedium || p.Scope != model.ScopeFull || !p.SARIFUpload {
			t.Fatalf("unexpected top-level fields: %+v", p)
		}
		lim, err := p.ResolvedLimits()
		if err != nil || lim.MaxResults != 50000 || lim.MaxSARIFBytes != 32*1024*1024 {
			t.Fatalf("ResolvedLimits() = (%+v, %v)", lim, err)
		}
		rc := p.RulePackConfig()
		if !rc.R001.Enabled || !rc.R004.Enabled || len(rc.R004.Containment) != 1 {
			t.Fatalf("RulePackConfig() = %+v", rc)
		}
		if _, ok := p.Tools["zizmor"]; !ok {
			t.Fatalf("expected normalized lowercase key 'zizmor' in Tools: %+v", p.Tools)
		}
	})
}

func TestEffectiveToolModeLadder(t *testing.T) {
	p, err := ParsePolicy([]byte(`
version: 2
default_mode: shadow
tools:
  zizmor:
    mode: shadow
    warn_from: "2026-12-10"
    enforce_from: "2026-12-20"
  trivy:
    mode: enforce
    warn_from: "2027-01-01"
`))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name         string
		tool         string
		now          string
		wantMode     model.Mode
		wantPromoted bool
	}{
		{name: "before warn_from", tool: "zizmor", now: "2026-12-09T23:59:59Z", wantMode: model.ModeShadow, wantPromoted: false},
		{name: "on exact warn_from", tool: "zizmor", now: "2026-12-10T00:00:00Z", wantMode: model.ModeWarn, wantPromoted: true},
		{name: "between warn_from and enforce_from", tool: "zizmor", now: "2026-12-19T12:00:00Z", wantMode: model.ModeWarn, wantPromoted: true},
		{name: "on exact enforce_from", tool: "zizmor", now: "2026-12-20T00:00:00Z", wantMode: model.ModeEnforce, wantPromoted: true},
		{name: "after enforce_from", tool: "zizmor", now: "2027-01-05T00:00:00Z", wantMode: model.ModeEnforce, wantPromoted: true},
		{name: "already enforce does not downgrade", tool: "trivy", now: "2026-12-15T00:00:00Z", wantMode: model.ModeEnforce, wantPromoted: false},
		{name: "unconfigured tool uses default_mode", tool: "gitleaks", now: "2026-12-25T00:00:00Z", wantMode: model.ModeShadow, wantPromoted: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			gotMode, gotPromoted := p.EffectiveToolMode(tc.tool, ts)
			if gotMode != tc.wantMode || gotPromoted != tc.wantPromoted {
				t.Fatalf("EffectiveToolMode(%q, %s) = (%q, %v), want (%q, %v)", tc.tool, tc.now, gotMode, gotPromoted, tc.wantMode, tc.wantPromoted)
			}
		})
	}
}

func TestIsExcludedGlobs(t *testing.T) {
	p, err := ParsePolicy([]byte(`
version: 2
exclude:
  - vendor/**
  - "**/generated/**"
  - "**/*.tf"
  - "*.md"
`))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		path string
		want bool
	}{
		{path: "vendor/a.go", want: true},
		{path: "vendor/pkg/a.go", want: true},
		{path: "myvendor/a.go", want: false},
		{path: "generated/x.go", want: true},
		{path: "services/api/generated/schema.pb.go", want: true},
		{path: "main.tf", want: true},
		{path: "infra/aws/iam.tf", want: true},
		{path: "README.md", want: true},
		{path: "docs/README.md", want: false},
		{path: "src/app.go", want: false},
	}

	for _, tc := range tests {
		if got := p.IsExcluded(tc.path); got != tc.want {
			t.Errorf("IsExcluded(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestParsePolicyFailClosed(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{name: "empty document", yaml: "   \n", wantErr: ErrInvalidPolicy},
		{name: "unknown top-level field", yaml: "version: 2\nunknown_field: 123\n", wantErr: ErrInvalidPolicy},
		{name: "typo defaultMode", yaml: "version: 2\ndefaultMode: enforce\n", wantErr: ErrInvalidPolicy},
		{name: "missing version", yaml: "default_mode: enforce\n", wantErr: ErrUnknownPolicyVersion},
		{name: "version 1 rejected", yaml: "version: 1\n", wantErr: ErrUnknownPolicyVersion},
		{name: "version 3 rejected", yaml: "version: 3\n", wantErr: ErrUnknownPolicyVersion},
		{name: "invalid enforce_from date 2026-02-30", yaml: "version: 2\ntools:\n  zizmor:\n    enforce_from: \"2026-02-30\"\n", wantErr: ErrInvalidPolicy},
		{name: "invalid enforce_from text", yaml: "version: 2\ntools:\n  zizmor:\n    enforce_from: tomorrow\n", wantErr: ErrInvalidPolicy},
		{name: "warn_from after enforce_from", yaml: "version: 2\ntools:\n  zizmor:\n    warn_from: \"2026-12-20\"\n    enforce_from: \"2026-12-10\"\n", wantErr: ErrInvalidPolicy},
		{name: "max_sarif_mb exceeds 64", yaml: "version: 2\nlimits:\n  max_sarif_mb: 65\n", wantErr: ingest.ErrInvalidLimitConfig},
		{name: "max_results exceeds 100000", yaml: "version: 2\nlimits:\n  max_results: 100001\n", wantErr: ingest.ErrInvalidLimitConfig},
		{name: "negative suppressions.max_new", yaml: "version: 2\nsuppressions:\n  max_new: -1\n", wantErr: ErrInvalidPolicy},
		{name: "path traversal in exclude", yaml: "version: 2\nexclude:\n  - ../secret/**\n", wantErr: ingest.ErrPathTraversal},
		{name: "leading slash in exclude", yaml: "version: 2\nexclude:\n  - /etc/**\n", wantErr: ingest.ErrPathTraversal},
		{name: "oversized YAML > 1 MiB", yaml: "version: 2\n# " + strings.Repeat("a", int(ingest.MaxYAMLBytes)+64), wantErr: ingest.ErrPayloadTooLarge},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(tc.yaml))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParsePolicy() err = %v, want %v", err, tc.wantErr)
			}
			if ExitCodeForError(err) != model.ExitConfigError {
				t.Fatalf("ExitCodeForError(err) = %v, want ExitConfigError (4)", ExitCodeForError(err))
			}
		})
	}
}

func TestPolicyCanonicalHashDeterminism(t *testing.T) {
	p1, err := ParsePolicy([]byte("version: 2\ndefault_mode: shadow\ntools:\n  b:\n    mode: warn\n  a:\n    mode: enforce\n"))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParsePolicy([]byte("version: 2\ndefault_mode: shadow\ntools:\n  a:\n    mode: enforce\n  b:\n    mode: warn\n"))
	if err != nil {
		t.Fatal(err)
	}

	h1, err := p1.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := p2.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.ParseDetailHash(h1); err != nil {
		t.Fatalf("CanonicalHash() produced invalid hex digest %q: %v", h1, err)
	}
	if h1 != h2 {
		t.Fatalf("CanonicalHash() not deterministic across key order: %s vs %s", h1, h2)
	}

	p2.FailOn = model.SeverityCritical
	h3, err := p2.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	if h3 == h1 {
		t.Fatal("CanonicalHash() did not change when FailOn changed")
	}
}
