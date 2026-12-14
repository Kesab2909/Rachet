package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestGitleaksSecretRedactionInvariant(t *testing.T) {
	const canary = "AKIAIOSFODNN7EXAMPLE_CANARY_998877"
	const canary2 = "AKIAIOSFODNN7EXAMPLE_CANARY_001122"

	t.Run("SARIF path scrubs raw secret and hashes for DetailHash", func(t *testing.T) {
		makeSARIF := func(sec string) string {
			return `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "Gitleaks" } },
    "results": [{
      "ruleId": "aws-access-token",
      "level": "error",
      "message": { "text": "AWS Access Token detected: ` + sec + `" },
      "partialFingerprints": { "gitleaks/v1": "abc123fp" },
      "properties": { "secret": "` + sec + `" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "config/prod.env" },
          "region": {
            "startLine": 12,
            "snippet": { "text": "AWS_ACCESS_KEY_ID=` + sec + `" }
          }
        }
      }]
    }]
  }]
}`
		}

		p1, err := ParseSARIF(strings.NewReader(makeSARIF(canary)), ParseOptions{
			Extractors: map[string]AnchorExtractor{"gitleaks": NewGitleaksExtractor()},
		})
		if err != nil {
			t.Fatalf("ParseSARIF(gitleaks) error: %v", err)
		}
		p2, err := ParseSARIF(strings.NewReader(makeSARIF(canary2)), ParseOptions{
			Extractors: map[string]AnchorExtractor{"gitleaks": NewGitleaksExtractor()},
		})
		if err != nil {
			t.Fatalf("ParseSARIF(gitleaks 2) error: %v", err)
		}

		marshaled, err := json.Marshal(p1)
		if err != nil {
			t.Fatalf("json.Marshal(ParsedSARIF) error: %v", err)
		}
		if bytes.Contains(marshaled, []byte(canary)) {
			t.Fatalf("CRITICAL: raw secret leaked into marshaled ParsedSARIF: %s", string(marshaled))
		}
		f1 := p1.Findings[0]
		if !f1.SecretRedacted {
			t.Fatal("expected SecretRedacted == true")
		}
		if f1.Anchor != "fp:abc123fp" {
			t.Fatalf("Anchor = %q, want fp:abc123fp", f1.Anchor)
		}
		if _, err := model.ParseDetailHash(string(f1.DetailHash)); err != nil {
			t.Fatalf("invalid DetailHash %q: %v", f1.DetailHash, err)
		}
		if f1.DetailHash == p2.Findings[0].DetailHash {
			t.Fatal("expected DetailHash to change when secret changes")
		}
	})

	t.Run("Native Gitleaks JSON scrubs Secret and Match everywhere", func(t *testing.T) {
		makeJSON := func(sec string) string {
			return `[
  {
    "RuleID": "aws-access-token",
    "Description": "Leaked key ` + sec + ` in env",
    "StartLine": 12,
    "EndLine": 12,
    "StartColumn": 5,
    "EndColumn": 45,
    "Match": "AWS_KEY=` + sec + `",
    "Secret": "` + sec + `",
    "File": "config/prod.env",
    "Fingerprint": "prod.env:aws-access-token:12"
  },
  {
    "RuleID": "generic-api-key",
    "Description": "Fallback line anchor",
    "StartLine": 25,
    "Match": "TOKEN=` + sec + `",
    "Secret": "` + sec + `",
    "File": "config/prod.env"
  }
]`
		}

		p1, err := ParseGitleaksJSON(strings.NewReader(makeJSON(canary)), ParseOptions{})
		if err != nil {
			t.Fatalf("ParseGitleaksJSON() error: %v", err)
		}
		p2, err := ParseGitleaksJSON(strings.NewReader(makeJSON(canary2)), ParseOptions{})
		if err != nil {
			t.Fatalf("ParseGitleaksJSON(2) error: %v", err)
		}

		marshaled, err := json.Marshal(p1)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(marshaled, []byte(canary)) {
			t.Fatalf("CRITICAL: raw secret leaked into marshaled Gitleaks ParsedSARIF: %s", string(marshaled))
		}
		if p1.TotalResults != 2 {
			t.Fatalf("TotalResults = %d, want 2", p1.TotalResults)
		}
		for i, f := range p1.Findings {
			if !f.SecretRedacted {
				t.Fatalf("Findings[%d].SecretRedacted = false, want true", i)
			}
			if f.DetailHash == p2.Findings[i].DetailHash {
				t.Fatalf("Findings[%d].DetailHash did not change when secret changed", i)
			}
		}
		if p1.Findings[0].Anchor != "fp:prod.env:aws-access-token:12" {
			t.Fatalf("Findings[0].Anchor = %q, want fp:...", p1.Findings[0].Anchor)
		}
		if p1.Findings[1].Anchor != "line:25" {
			t.Fatalf("Findings[1].Anchor = %q, want line:25", p1.Findings[1].Anchor)
		}
	})
}

func TestTrivyExtractorAndNativeJSON(t *testing.T) {
	ext := NewTrivyExtractor()
	if ext.ToolName() != "trivy" {
		t.Fatalf("ToolName() = %q, want trivy", ext.ToolName())
	}
	if _, matched, err := ext.ExtractAnchor(AnchorContext{Tool: "gitleaks"}); err != nil || matched {
		t.Fatalf("non-trivy tool got matched=%v err=%v", matched, err)
	}

	t.Run("SARIF fingerprint and PkgName extraction", func(t *testing.T) {
		doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "Trivy" } },
    "results": [
      {
        "ruleId": "CVE-2024-0001",
        "message": { "text": "vuln 1" },
        "partialFingerprints": { "trivy/v1": "fp123" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "go.mod" }, "region": { "startLine": 1 } } }]
      },
      {
        "ruleId": "CVE-2024-0002",
        "message": { "text": "vuln 2" },
        "properties": { "PkgName": "openssl", "InstalledVersion": "1.1.1k" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "Dockerfile" }, "region": { "startLine": 1 } } }]
      }
    ]
  }]
}`
		parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{
			Extractors: map[string]AnchorExtractor{"trivy": ext},
		})
		if err != nil {
			t.Fatalf("ParseSARIF(trivy) error: %v", err)
		}
		if parsed.Findings[0].Anchor != "fp:fp123" {
			t.Fatalf("Findings[0].Anchor = %q, want fp:fp123", parsed.Findings[0].Anchor)
		}
		if parsed.Findings[1].Anchor != "pkg:openssl@1.1.1k" {
			t.Fatalf("Findings[1].Anchor = %q, want pkg:openssl@1.1.1k", parsed.Findings[1].Anchor)
		}
	})

	t.Run("Native Trivy JSON vulnerabilities, misconfigs, and redacted secrets", func(t *testing.T) {
		const secretCanary = "ghp_CANARY_TRIVY_SECRET_123456"
		report := `{
  "SchemaVersion": 2,
  "Metadata": { "Trivy": { "Version": "0.56.2" } },
  "Results": [
    {
      "Target": "Dockerfile",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2024-9999",
          "PkgName": "openssl",
          "InstalledVersion": "1.1.1k",
          "Title": "OpenSSL buffer overflow",
          "Severity": "CRITICAL"
        }
      ]
    },
    {
      "Target": "infra/s3.tf",
      "Misconfigurations": [
        {
          "ID": "AVD-AWS-0089",
          "AVDID": "AVD-AWS-0089",
          "Title": "S3 bucket logging disabled",
          "Severity": "MEDIUM",
          "CauseMetadata": {
            "Resource": "aws_s3_bucket.logs",
            "StartLine": 4,
            "EndLine": 8,
            "Code": { "Lines": [{ "Number": 4, "Content": "resource \"aws_s3_bucket\" \"logs\" {" }] }
          }
        }
      ]
    },
    {
      "Target": "scripts/deploy.sh",
      "Secrets": [
        {
          "RuleID": "github-pat",
          "Severity": "HIGH",
          "Title": "GitHub PAT: ` + secretCanary + `",
          "StartLine": 7,
          "EndLine": 7,
          "Match": "` + secretCanary + `"
        }
      ]
    }
  ]
}`
		parsed, err := ParseTrivyJSON(strings.NewReader(report), ParseOptions{})
		if err != nil {
			t.Fatalf("ParseTrivyJSON() error: %v", err)
		}
		if parsed.TotalResults != 3 || parsed.ScannerVersions["trivy"] != "0.56.2" {
			t.Fatalf("unexpected metadata: total=%d versions=%+v", parsed.TotalResults, parsed.ScannerVersions)
		}
		marshaled, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(marshaled, []byte(secretCanary)) {
			t.Fatalf("CRITICAL: raw secret leaked into Trivy ParsedSARIF: %s", string(marshaled))
		}

		// Sorted order by PrimaryKey: AVD-AWS-0089 < CVE-2024-9999 < github-pat
		if parsed.Findings[0].Anchor != "aws_s3_bucket.logs" || parsed.Findings[0].Severity != model.SeverityMedium {
			t.Fatalf("Findings[0] = %+v", parsed.Findings[0])
		}
		if parsed.Findings[1].Anchor != "pkg:openssl@1.1.1k" || parsed.Findings[1].Severity != model.SeverityCritical {
			t.Fatalf("Findings[1] = %+v", parsed.Findings[1])
		}
		if parsed.Findings[2].Anchor != "line:7" || !parsed.Findings[2].SecretRedacted {
			t.Fatalf("Findings[2] = %+v", parsed.Findings[2])
		}
	})
}

func TestTrivyAndGitleaksHostileInputs(t *testing.T) {
	smallBytes := ParseOptions{Limits: Limits{MaxSARIFBytes: 32, MaxResults: 10, MaxYAMLBytes: MaxYAMLBytes, MaxStringLen: MaxStringLen}}
	oneResult := ParseOptions{Limits: Limits{MaxSARIFBytes: DefaultMaxSARIFBytes, MaxResults: 1, MaxYAMLBytes: MaxYAMLBytes, MaxStringLen: MaxStringLen}}

	trivyTests := []struct {
		name    string
		payload string
		opts    ParseOptions
		wantErr error
	}{
		{name: "malformed trivy JSON", payload: `{bad`, wantErr: ErrInvalidTrivyJSON},
		{name: "bad schema version", payload: `{"SchemaVersion":99,"Results":[]}`, wantErr: ErrInvalidTrivyJSON},
		{name: "oversized trivy payload", payload: `{"SchemaVersion":2,"Results":[]}` + strings.Repeat(" ", 64), opts: smallBytes, wantErr: ErrPayloadTooLarge},
		{name: "trivy path traversal", payload: `{"SchemaVersion":2,"Results":[{"Target":"../../etc/passwd","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"p"}]}]}`, wantErr: ErrPathTraversal},
		{name: "trivy result limit exceeded", payload: `{"SchemaVersion":2,"Results":[{"Target":"a.go","Vulnerabilities":[{"VulnerabilityID":"C1","PkgName":"p1"},{"VulnerabilityID":"C2","PkgName":"p2"}]}]}`, opts: oneResult, wantErr: ErrResultLimitExceeded},
	}
	for _, tc := range trivyTests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseTrivyJSON(strings.NewReader(tc.payload), tc.opts); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseTrivyJSON() err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	gitleaksTests := []struct {
		name    string
		payload string
		opts    ParseOptions
		wantErr error
	}{
		{name: "malformed gitleaks JSON", payload: `[bad`, wantErr: ErrInvalidGitleaksJSON},
		{name: "not an array", payload: `{}`, wantErr: ErrInvalidGitleaksJSON},
		{name: "oversized gitleaks payload", payload: `[{"RuleID":"r","File":"a.go"}]` + strings.Repeat(" ", 64), opts: smallBytes, wantErr: ErrPayloadTooLarge},
		{name: "gitleaks path traversal", payload: `[{"RuleID":"r","File":"../../etc/shadow","StartLine":1}]`, wantErr: ErrPathTraversal},
		{name: "gitleaks result limit exceeded", payload: `[{"RuleID":"r1","File":"a.go","StartLine":1},{"RuleID":"r2","File":"b.go","StartLine":1}]`, opts: oneResult, wantErr: ErrResultLimitExceeded},
	}
	for _, tc := range gitleaksTests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseGitleaksJSON(strings.NewReader(tc.payload), tc.opts); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseGitleaksJSON() err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Pipe '|' injection in Trivy PkgName and Gitleaks Fingerprint is sanitized cleanly
	trivyPipe := `{"SchemaVersion":2,"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"bad|pkg\n"}]}]}`
	tp, err := ParseTrivyJSON(strings.NewReader(trivyPipe), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseTrivyJSON(pipe) unexpected error: %v", err)
	}
	if _, _, _, _, err := tp.Findings[0].PrimaryKey.Parse(); err != nil {
		t.Fatalf("Trivy PrimaryKey.Parse() failed: %v", err)
	}

	gitleaksPipe := `[{"RuleID":"r|1","File":"a.env","StartLine":1,"Fingerprint":"fp|evil\n","Secret":"s"}]`
	gp, err := ParseGitleaksJSON(strings.NewReader(gitleaksPipe), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseGitleaksJSON(pipe) unexpected error: %v", err)
	}
	if _, _, _, _, err := gp.Findings[0].PrimaryKey.Parse(); err != nil {
		t.Fatalf("Gitleaks PrimaryKey.Parse() failed: %v", err)
	}
}
