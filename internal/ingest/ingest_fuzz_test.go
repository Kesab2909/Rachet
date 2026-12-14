package ingest

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

var fuzzLimits = Limits{
	MaxSARIFBytes: 256 * 1024,
	MaxResults:    500,
	MaxYAMLBytes:  64 * 1024,
	MaxStringLen:  MaxStringLen,
}

func assertFindingInvariants(t *testing.T, f model.Finding) {
	t.Helper()
	if err := f.Validate(); err != nil {
		t.Fatalf("returned finding failed Validate(): %v (%+v)", err, f)
	}
	if strings.HasPrefix(f.File, "/") || strings.Contains(f.File, "\\") {
		t.Fatalf("finding.File %q is not normalized relative POSIX path", f.File)
	}
	for _, seg := range strings.Split(f.File, "/") {
		if seg == ".." || seg == "" {
			t.Fatalf("finding.File %q contains forbidden segment %q", f.File, seg)
		}
	}
	if !filepath.IsLocal(filepath.FromSlash(f.File)) {
		t.Fatalf("finding.File %q failed filepath.IsLocal", f.File)
	}
}

func FuzzSanitizePath(f *testing.F) {
	seeds := []string{
		"src/app.go",
		"./.github/workflows/ci.yml",
		`infra\main.tf`,
		"file://pkg/auth/token.go",
		"../secret.txt",
		"a/../../etc/passwd",
		"/etc/passwd",
		`C:\Windows\System32\drivers\etc\hosts`,
		"%2e%2e/secret",
		"%2Fetc%2Fpasswd",
		"foo\x00bar.go",
		".",
		"",
		strings.Repeat("a/", 2500) + "file.go",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		cleaned, err := SanitizeArtifactPath(raw)
		if err != nil {
			return
		}
		if cleaned == "" || cleaned == "." || cleaned == ".." {
			t.Fatalf("SanitizeArtifactPath(%q) returned invalid cleaned path %q", raw, cleaned)
		}
		if strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "\\") {
			t.Fatalf("SanitizeArtifactPath(%q) returned non-POSIX/abs path %q", raw, cleaned)
		}
		if !filepath.IsLocal(filepath.FromSlash(cleaned)) {
			t.Fatalf("SanitizeArtifactPath(%q) = %q failed filepath.IsLocal", raw, cleaned)
		}
		if len(cleaned) > MaxStringLen {
			t.Fatalf("SanitizeArtifactPath(%q) exceeded MaxStringLen: %d", raw, len(cleaned))
		}
	})
}

func FuzzParseSARIF(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"results":[{"ruleId":"unpinned-uses","locations":[{"physicalLocation":{"artifactLocation":{"uri":".github/workflows/ci.yml"},"region":{"startLine":5}}}]}]}]}`),
		[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"checkov"}},"results":[{"ruleId":"CKV_AWS_1","properties":{"resource":"aws_s3_bucket.b"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"main.tf"},"region":{"startLine":1}}}]}]}]}`),
		[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"trivy"}},"results":[{"ruleId":"CVE-2026-1","properties":{"PkgName":"openssl"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Dockerfile"},"region":{"startLine":1}}}]}]}]}`),
		[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"aws-key","message":{"text":"leaked"},"properties":{"secret":"AKIA_CANARY"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":".env"},"region":{"startLine":2,"snippet":{"text":"AKIA_CANARY"}}}}]}]}]}`),
		[]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"custom"}},"results":[{"ruleId":"r1","locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.go"},"region":{"startLine":1}}}]}]}]}`),
		[]byte(`{"version":"2.0.0","runs":[]}`),
		[]byte(`{"version":"2.1.0",`),
		{},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	opts := DefaultParseOptions("", fuzzLimits)
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseSARIF(bytes.NewReader(data), opts)
		if err != nil {
			return
		}
		for _, finding := range parsed.Findings {
			assertFindingInvariants(t, finding)
		}
	})
}

func FuzzParseCheckovJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_AWS_20","repo_file_path":"infra/s3.tf","file_line_range":[1,5],"resource":"aws_s3_bucket.b","severity":"HIGH"}]}}`),
		[]byte(`[{"check_type":"kubernetes","results":{"failed_checks":[{"check_id":"CKV_K8S_1","repo_file_path":"k8s/app.yaml","file_line_range":[1,10]}]}}]`),
		[]byte(`{bad`),
		{},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	opts := DefaultParseOptions("", fuzzLimits)
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseCheckovJSON(bytes.NewReader(data), opts)
		if err != nil {
			return
		}
		for _, finding := range parsed.Findings {
			assertFindingInvariants(t, finding)
		}
	})
}

func FuzzParseTrivyJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"SchemaVersion":2,"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"yaml","InstalledVersion":"v3.0.1","Severity":"HIGH"}]}]}`),
		[]byte(`{"SchemaVersion":2,"Results":[{"Target":"infra/main.tf","Misconfigurations":[{"ID":"AVD-AWS-1","Severity":"MEDIUM","CauseMetadata":{"Resource":"aws_s3_bucket.logs","StartLine":1,"EndLine":3}}]}]}`),
		[]byte(`{"SchemaVersion":2,"Results":[{"Target":".env","Secrets":[{"RuleID":"aws-secret","Severity":"CRITICAL","Title":"Secret leak","StartLine":2,"EndLine":2,"Match":"SECRET_CANARY"}]}]}`),
		[]byte(`{bad`),
		{},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	opts := DefaultParseOptions("", fuzzLimits)
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseTrivyJSON(bytes.NewReader(data), opts)
		if err != nil {
			return
		}
		for _, finding := range parsed.Findings {
			assertFindingInvariants(t, finding)
		}
	})
}

func FuzzParseGitleaksJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`[{"RuleID":"aws-access-token","Description":"Leaked AKIA_CANARY_XYZ","StartLine":4,"EndLine":4,"Match":"KEY=AKIA_CANARY_XYZ","Secret":"AKIA_CANARY_XYZ","File":"config/prod.env","Fingerprint":"fp1"}]`),
		[]byte(`[{"RuleID":"generic-secret","Description":"Secret found","StartLine":1,"File":".env","Secret":"CANARY_TOKEN_123"}]`),
		[]byte(`[bad`),
		{},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	opts := DefaultParseOptions("", fuzzLimits)
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseGitleaksJSON(bytes.NewReader(data), opts)
		if err != nil {
			return
		}
		for _, finding := range parsed.Findings {
			assertFindingInvariants(t, finding)
			if !finding.SecretRedacted {
				t.Fatalf("Gitleaks finding missing SecretRedacted=true: %+v", finding)
			}
			if strings.Contains(finding.Message, "AKIA_CANARY_XYZ") || strings.Contains(finding.Anchor, "AKIA_CANARY_XYZ") {
				t.Fatalf("canary secret leaked in Gitleaks finding: %+v", finding)
			}
		}
	})
}

func TestDefaultRegistryAndParseAuto(t *testing.T) {
	reg := DefaultRegistry()
	for _, tool := range []string{"zizmor", "checkov", "trivy", "gitleaks"} {
		ext, ok := reg.Extractors[tool]
		if !ok || ext == nil || ext.ToolName() != tool {
			t.Fatalf("DefaultRegistry missing valid extractor for %q", tool)
		}
	}

	tests := []struct {
		name       string
		formatHint string
		payload    []byte
		wantTool   string
		wantErr    error
		wantExit   model.ExitCode
	}{
		{
			name:       "empty formatHint defaults to sarif",
			formatHint: "",
			payload:    []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"results":[{"ruleId":"r1","locations":[{"physicalLocation":{"artifactLocation":{"uri":".github/workflows/ci.yml"},"region":{"startLine":1}}}]}]}]}`),
			wantTool:   "zizmor",
		},
		{
			name:       "explicit sarif formatHint",
			formatHint: "sarif",
			payload:    []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"trivy"}},"results":[{"ruleId":"CVE-1","properties":{"PkgName":"openssl"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Dockerfile"},"region":{"startLine":1}}}]}]}]}`),
			wantTool:   "trivy",
		},
		{
			name:       "checkov-json formatHint",
			formatHint: "checkov-json",
			payload:    []byte(`{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_1","repo_file_path":"main.tf","file_line_range":[1,2],"resource":"aws_s3_bucket.b"}]}}`),
			wantTool:   "checkov",
		},
		{
			name:       "trivy-json formatHint",
			formatHint: "trivy-json",
			payload:    []byte(`{"SchemaVersion":2,"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"yaml","Severity":"HIGH"}]}]}`),
			wantTool:   "trivy",
		},
		{
			name:       "gitleaks-json formatHint",
			formatHint: "gitleaks-json",
			payload:    []byte(`[{"RuleID":"aws-key","File":".env","StartLine":1,"Secret":"CANARY","Fingerprint":"fp1"}]`),
			wantTool:   "gitleaks",
		},
		{
			name:       "unknown formatHint fails closed with ExitConfigError",
			formatHint: "xml-unknown",
			payload:    []byte(`{}`),
			wantErr:    ErrUnsupportedFormat,
			wantExit:   model.ExitConfigError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseAuto(tc.payload, tc.formatHint, reg)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ParseAuto() err = %v, want %v", err, tc.wantErr)
				}
				if gotExit := ExitCodeForError(err); gotExit != tc.wantExit {
					t.Fatalf("ExitCodeForError(%v) = %v, want %v", err, gotExit, tc.wantExit)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseAuto() unexpected error: %v", err)
			}
			if len(parsed.Findings) != 1 || parsed.Findings[0].Tool != tc.wantTool {
				t.Fatalf("ParseAuto() findings = %+v, want 1 finding for %q", parsed.Findings, tc.wantTool)
			}
			assertFindingInvariants(t, parsed.Findings[0])
		})
	}
}

func TestAdversarialPayloadsFailClosed(t *testing.T) {
	reg := DefaultRegistry()
	deepNested := append(bytes.Repeat([]byte("{\"a\":"), 10050), []byte("1")...)
	deepNested = append(deepNested, bytes.Repeat([]byte("}"), 10050)...)

	bomInvalidUTF8 := append([]byte{0xEF, 0xBB, 0xBF, 0xFF, 0xFE}, []byte(`{"version":"2.1.0"}`)...)

	tests := []struct {
		name       string
		formatHint string
		payload    []byte
	}{
		{name: "sarif UTF-8 BOM and invalid UTF-8", formatHint: "sarif", payload: bomInvalidUTF8},
		{name: "sarif deeply nested JSON", formatHint: "sarif", payload: deepNested},
		{name: "checkov deeply nested JSON", formatHint: "checkov-json", payload: deepNested},
		{name: "trivy deeply nested JSON", formatHint: "trivy-json", payload: deepNested},
		{name: "gitleaks deeply nested JSON", formatHint: "gitleaks-json", payload: deepNested},
		{name: "sarif null-byte path smuggling", formatHint: "sarif", payload: []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a\u0000b.go"},"region":{"startLine":1}}}]}]}]}`)},
		{name: "checkov null-byte path smuggling", formatHint: "checkov-json", payload: []byte(`{"check_type":"tf","results":{"failed_checks":[{"check_id":"CKV_1","repo_file_path":"a\u0000b.tf"}]}}`)},
		{name: "trivy null-byte path smuggling", formatHint: "trivy-json", payload: []byte(`{"SchemaVersion":2,"Results":[{"Target":"a\u0000b.go","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"p"}]}]}`)},
		{name: "gitleaks null-byte path smuggling", formatHint: "gitleaks-json", payload: []byte(`[{"RuleID":"r","File":"a\u0000b.env","StartLine":1}]`)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAuto(tc.payload, tc.formatHint, reg); err == nil {
				t.Fatalf("expected error for adversarial payload %s, got nil", tc.name)
			}
		})
	}
}
