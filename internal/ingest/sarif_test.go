package ingest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

type stubExtractor struct {
	tool    string
	matched bool
	res     AnchorResult
	err     error
}

func (s stubExtractor) ToolName() string { return s.tool }
func (s stubExtractor) ExtractAnchor(_ AnchorContext) (AnchorResult, bool, error) {
	return s.res, s.matched, s.err
}

func TestParseSARIFValidAndSeverityOrdering(t *testing.T) {
	doc := `{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Semgrep",
          "semanticVersion": "1.90.0",
          "rules": [
            {
              "id": "go.sql.sqli",
              "defaultConfiguration": { "level": "warning" },
              "properties": { "security-severity": "9.1" }
            },
            {
              "id": "go.xss.template",
              "defaultConfiguration": { "level": "warning" },
              "properties": { "security-severity": 7.5 }
            },
            {
              "id": "go.info.note",
              "defaultConfiguration": { "level": "note" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleIndex": 2,
          "level": "error",
          "message": { "text": "overridden to high via result.level" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "pkg/z/file.go" },
                "region": { "startLine": 20, "startColumn": 5, "snippet": { "text": "fmt.Println(x)" } }
              },
              "logicalLocations": [{ "fullyQualifiedName": "pkg/z.Print" }]
            }
          ]
        },
        {
          "ruleId": "go.sql.sqli",
          "message": { "text": "sql injection" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "./pkg/a/db.go" },
                "region": { "startLine": 12, "startColumn": 2, "snippet": { "text": "db.Exec(q)" } }
              },
              "logicalLocations": [{ "name": "Query" }]
            }
          ]
        },
        {
          "ruleId": "go.xss.template",
          "message": { "text": "xss" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "pkg/a/web.go" },
                "region": { "startLine": 8 }
              }
            }
          ]
        }
      ]
    }
  ]
}`

	parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseSARIF() unexpected error: %v", err)
	}
	if parsed.TotalResults != 3 {
		t.Fatalf("TotalResults = %d, want 3", parsed.TotalResults)
	}
	if parsed.ScannerVersions["semgrep"] != "1.90.0" {
		t.Fatalf("ScannerVersions[semgrep] = %q, want 1.90.0", parsed.ScannerVersions["semgrep"])
	}
	if len(parsed.Findings) != 3 {
		t.Fatalf("len(Findings) = %d, want 3", len(parsed.Findings))
	}

	// Deterministic CompareFindings order sorts by PrimaryKey ascending:
	// semgrep|go.info.note|... < semgrep|go.sql.sqli|... < semgrep|go.xss.template|...
	if parsed.Findings[0].RuleID != "go.info.note" || parsed.Findings[0].Severity != model.SeverityHigh {
		t.Fatalf("Findings[0] = %+v, want go.info.note with high severity", parsed.Findings[0])
	}
	if parsed.Findings[1].RuleID != "go.sql.sqli" || parsed.Findings[1].Severity != model.SeverityCritical {
		t.Fatalf("Findings[1] = %+v, want go.sql.sqli with critical severity", parsed.Findings[1])
	}
	if parsed.Findings[2].RuleID != "go.xss.template" || parsed.Findings[2].Severity != model.SeverityHigh {
		t.Fatalf("Findings[2] = %+v, want go.xss.template with high severity", parsed.Findings[2])
	}
}

func TestAnchorFallbackChain(t *testing.T) {
	t.Run("custom extractor takes highest precedence", func(t *testing.T) {
		doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor" } },
    "results": [{
      "ruleId": "unpinned-uses",
      "message": { "text": "pin action" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": ".github/workflows/ci.yml" },
          "region": { "startLine": 15, "snippet": { "text": "uses: actions/checkout@v4" } }
        },
        "logicalLocations": [{ "fullyQualifiedName": "jobs.build" }]
      }]
    }]
  }]
}`
		parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{
			Extractors: map[string]AnchorExtractor{
				"zizmor": stubExtractor{
					tool:    "zizmor",
					matched: true,
					res: AnchorResult{
						Anchor:         "jobs.build.steps[actions/checkout]",
						WeakAnchor:     false,
						DetailSnippet:  "uses: actions/checkout@v4",
						SecretRedacted: false,
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("ParseSARIF() unexpected error: %v", err)
		}
		got := parsed.Findings[0]
		if got.Anchor != "jobs.build.steps[actions/checkout]" || got.WeakAnchor {
			t.Fatalf("got anchor=%q weak=%v, want custom non-weak anchor", got.Anchor, got.WeakAnchor)
		}
	})

	t.Run("logicalLocations fallback", func(t *testing.T) {
		doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "gosec" } },
    "results": [{
      "ruleId": "G101",
      "message": { "text": "hardcoded credential" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "pkg/auth.go" },
          "region": { "startLine": 10 },
          "contextRegion": { "snippet": { "text": "x := 1\ny := 2\nz := 3" } }
        },
        "logicalLocations": [{ "name": "short", "fullyQualifiedName": "pkg.AuthFunc" }]
      }]
    }]
  }]
}`
		parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{})
		if err != nil {
			t.Fatalf("ParseSARIF() unexpected error: %v", err)
		}
		got := parsed.Findings[0]
		if got.Anchor != "logical:pkg.AuthFunc" || got.WeakAnchor {
			t.Fatalf("got anchor=%q weak=%v, want logical:pkg.AuthFunc (weak=false)", got.Anchor, got.WeakAnchor)
		}
	})

	t.Run("3-line context hash stable across line shifts from contextRegion and RepoRoot", func(t *testing.T) {
		// Build a temp repo file where lines shifted by +20 lines
		repoRoot := t.TempDir()
		var lines []string
		for i := 0; i < 20; i++ {
			lines = append(lines, "// header padding line")
		}
		lines = append(lines, "func handler() {", "    db.Exec(userInput)", "}")
		if err := os.MkdirAll(filepath.Join(repoRoot, "pkg"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "app.go"), []byte(strings.Join(lines, "\n")), 0o600); err != nil {
			t.Fatal(err)
		}

		docWithContextRegion := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "semgrep" } },
    "results": [{
      "ruleId": "sqli",
      "message": { "text": "sqli" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "pkg/app.go" },
          "region": { "startLine": 2 },
          "contextRegion": { "snippet": { "text": "func handler() {\n    db.Exec(userInput)\n}" } }
        }
      }]
    }]
  }]
}`
		docFromRepoRoot := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "semgrep" } },
    "results": [{
      "ruleId": "sqli",
      "message": { "text": "sqli" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "pkg/app.go" },
          "region": { "startLine": 22 }
        }
      }]
    }]
  }]
}`
		p1, err := ParseSARIF(strings.NewReader(docWithContextRegion), ParseOptions{})
		if err != nil {
			t.Fatalf("ParseSARIF(contextRegion) error: %v", err)
		}
		p2, err := ParseSARIF(strings.NewReader(docFromRepoRoot), ParseOptions{RepoRoot: repoRoot})
		if err != nil {
			t.Fatalf("ParseSARIF(RepoRoot) error: %v", err)
		}

		a1, a2 := p1.Findings[0].Anchor, p2.Findings[0].Anchor
		if !strings.HasPrefix(a1, "ctx:") || len(a1) != 20 || p1.Findings[0].WeakAnchor {
			t.Fatalf("unexpected context anchor: %q weak=%v", a1, p1.Findings[0].WeakAnchor)
		}
		if a1 != a2 {
			t.Fatalf("context anchor shifted across +20 lines: %q != %q", a1, a2)
		}
	})

	t.Run("ordinal fallback sets WeakAnchor true", func(t *testing.T) {
		doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "trivy" } },
    "results": [
      {
        "ruleId": "CVE-2026-0001",
        "message": { "text": "vuln 1" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "go.mod" }, "region": { "startLine": 5 } } }]
      },
      {
        "ruleId": "CVE-2026-0001",
        "message": { "text": "vuln 2" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "go.mod" }, "region": { "startLine": 9 } } }]
      }
    ]
  }]
}`
		parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{})
		if err != nil {
			t.Fatalf("ParseSARIF() unexpected error: %v", err)
		}
		if parsed.Findings[0].Anchor != "ordinal:1" || !parsed.Findings[0].WeakAnchor {
			t.Fatalf("Findings[0] = %+v, want ordinal:1 with WeakAnchor=true", parsed.Findings[0])
		}
		if parsed.Findings[1].Anchor != "ordinal:2" || !parsed.Findings[1].WeakAnchor {
			t.Fatalf("Findings[1] = %+v, want ordinal:2 with WeakAnchor=true", parsed.Findings[1])
		}
	})
}

func TestParseSARIFHostileAndMalformed(t *testing.T) {
	tests := []struct {
		name     string
		doc      string
		opts     ParseOptions
		wantErr  error
		wantExit model.ExitCode
	}{
		{
			name:     "wrong SARIF version 2.0.0",
			doc:      `{"version":"2.0.0","runs":[]}`,
			wantErr:  ErrInvalidSARIF,
			wantExit: model.ExitScannerError,
		},
		{
			name:     "empty SARIF version",
			doc:      `{"runs":[]}`,
			wantErr:  ErrInvalidSARIF,
			wantExit: model.ExitScannerError,
		},
		{
			name:     "invalid JSON",
			doc:      `{"version":"2.1.0",`,
			wantErr:  ErrInvalidSARIF,
			wantExit: model.ExitScannerError,
		},
		{
			name:     "missing artifactLocation uri",
			doc:      `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":""},"region":{"startLine":1}}}]}]}]}`,
			wantErr:  ErrPathTraversal,
			wantExit: model.ExitScannerError,
		},
		{
			name:     "startLine <= 0",
			doc:      `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":0}}}]}]}]}`,
			wantErr:  ErrInvalidSARIF,
			wantExit: model.ExitScannerError,
		},
		{
			name:     "path traversal in artifactLocation",
			doc:      `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"../../etc/passwd"},"region":{"startLine":1}}}]}]}]}`,
			wantErr:  ErrPathTraversal,
			wantExit: model.ExitScannerError,
		},
		{
			name:     "oversized SARIF payload",
			doc:      `{"version":"2.1.0","runs":[]}` + strings.Repeat(" ", 1024),
			opts:     ParseOptions{Limits: Limits{MaxSARIFBytes: 100, MaxResults: 10, MaxYAMLBytes: MaxYAMLBytes, MaxStringLen: MaxStringLen}},
			wantErr:  ErrPayloadTooLarge,
			wantExit: model.ExitScannerError,
		},
		{
			name: "result count exceeded across multiple runs",
			doc: `{
  "version": "2.1.0",
  "runs": [
    {"tool":{"driver":{"name":"t1"}},"results":[{"ruleId":"r1","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1}}}]}]},
    {"tool":{"driver":{"name":"t2"}},"results":[{"ruleId":"r2","locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.go"},"region":{"startLine":1}}}]}]}
  ]
}`,
			opts:     ParseOptions{Limits: Limits{MaxSARIFBytes: DefaultMaxSARIFBytes, MaxResults: 1, MaxYAMLBytes: MaxYAMLBytes, MaxStringLen: MaxStringLen}},
			wantErr:  ErrResultLimitExceeded,
			wantExit: model.ExitScannerError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseSARIF(strings.NewReader(tc.doc), tc.opts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseSARIF() err = %v, want %v", err, tc.wantErr)
			}
			if gotExit := ExitCodeForError(err); gotExit != tc.wantExit {
				t.Fatalf("ExitCodeForError(err) = %v, want %v", gotExit, tc.wantExit)
			}
		})
	}
}

func TestParseSARIFSanitizesDelimiterAndControlChars(t *testing.T) {
	doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "custom|tool\n" } },
    "results": [{
      "ruleId": "rule|with\u0000pipe\r\n",
      "message": { "text": "msg\u0007ok" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "src/main.go" },
          "region": { "startLine": 3 }
        },
        "logicalLocations": [{ "fullyQualifiedName": "pkg|Fn\nName" }]
      }]
    }]
  }]
}`
	parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseSARIF() unexpected error: %v", err)
	}
	f := parsed.Findings[0]
	if _, _, _, _, err := f.PrimaryKey.Parse(); err != nil {
		t.Fatalf("PrimaryKey.Parse() failed after sanitization: %v", err)
	}
	if f.Tool != "customtool" || f.RuleID != "rulewithpipe" || f.Anchor != "logical:pkgFnName" {
		t.Fatalf("unexpected sanitized fields: tool=%q rule=%q anchor=%q", f.Tool, f.RuleID, f.Anchor)
	}
}
