package ingest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestCheckovExtractorViaParseSARIF(t *testing.T) {
	ext := NewCheckovExtractor()
	if ext.ToolName() != "checkov" {
		t.Fatalf("ToolName() = %q, want checkov", ext.ToolName())
	}
	if _, matched, err := ext.ExtractAnchor(AnchorContext{Tool: "zizmor"}); err != nil || matched {
		t.Fatalf("non-checkov tool got matched=%v err=%v, want false, nil", matched, err)
	}

	t.Run("properties resource extraction", func(t *testing.T) {
		doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "Checkov" } },
    "results": [{
      "ruleId": "CKV_AWS_274",
      "message": { "text": "Disallow IAM role assumption" },
      "properties": { "resource": "aws_iam_role.agent_role" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "infra/iam.tf" },
          "region": { "startLine": 12 }
        }
      }]
    }]
  }]
}`
		parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{
			Extractors: map[string]AnchorExtractor{"checkov": ext},
		})
		if err != nil {
			t.Fatalf("ParseSARIF() unexpected error: %v", err)
		}
		got := parsed.Findings[0]
		if got.Anchor != "aws_iam_role.agent_role" || got.WeakAnchor {
			t.Fatalf("got anchor=%q weak=%v, want aws_iam_role.agent_role (weak=false)", got.Anchor, got.WeakAnchor)
		}
	})

	t.Run("logicalLocations extraction", func(t *testing.T) {
		doc := `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "checkov" } },
    "results": [{
      "ruleId": "CKV_AWS_23",
      "message": { "text": "Ensure security group rule has description" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "infra/eks.tf" },
          "region": { "startLine": 20 }
        },
        "logicalLocations": [{ "fullyQualifiedName": "module.eks.aws_security_group.node" }]
      }]
    }]
  }]
}`
		parsed, err := ParseSARIF(strings.NewReader(doc), ParseOptions{
			Extractors: map[string]AnchorExtractor{"checkov": ext},
		})
		if err != nil {
			t.Fatalf("ParseSARIF() unexpected error: %v", err)
		}
		got := parsed.Findings[0]
		if got.Anchor != "module.eks.aws_security_group.node" || got.WeakAnchor {
			t.Fatalf("got anchor=%q weak=%v, want module.eks.aws_security_group.node (weak=false)", got.Anchor, got.WeakAnchor)
		}
	})

	t.Run("HCL block resolution across +40 line shift invariance", func(t *testing.T) {
		tfBefore := `# comment with { brace }
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "agent_role" {
  name               = "agent-${var.env}"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

module "vpc" {
  source = "./modules/vpc"
}
`
		var pad strings.Builder
		for i := 0; i < 40; i++ {
			pad.WriteString("# padding line\n")
		}
		tfAfter := pad.String() + tfBefore

		rootBefore := writeTempWorkflow(t, "infra/main.tf", tfBefore)
		rootAfter := writeTempWorkflow(t, "infra/main.tf", tfAfter)

		parseAt := func(root, rule string, line int) model.Finding {
			doc := fmt.Sprintf(`{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "checkov" } },
    "results": [{
      "ruleId": %q,
      "message": { "text": "checkov finding" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "infra/main.tf" },
          "region": { "startLine": %d }
        }
      }]
    }]
  }]
}`, rule, line)
			p, err := ParseSARIF(strings.NewReader(doc), ParseOptions{
				RepoRoot:   root,
				Extractors: map[string]AnchorExtractor{"checkov": ext},
			})
			if err != nil {
				t.Fatalf("ParseSARIF(line=%d) error: %v", line, err)
			}
			return p.Findings[0]
		}

		// data block (line 3 -> 43)
		d1, d2 := parseAt(rootBefore, "CKV_1", 3), parseAt(rootAfter, "CKV_1", 43)
		if d1.Anchor != "data.aws_iam_policy_document.trust" || d1.PrimaryKey != d2.PrimaryKey || d1.DetailHash != d2.DetailHash {
			t.Fatalf("data block invariance failed: %+v vs %+v", d1, d2)
		}

		// resource block (line 9 -> 49)
		r1, r2 := parseAt(rootBefore, "CKV_2", 9), parseAt(rootAfter, "CKV_2", 49)
		if r1.Anchor != "aws_iam_role.agent_role" || r1.PrimaryKey != r2.PrimaryKey || r1.DetailHash != r2.DetailHash {
			t.Fatalf("resource block invariance failed: %+v vs %+v", r1, r2)
		}

		// module block (line 14 -> 54)
		m1, m2 := parseAt(rootBefore, "CKV_3", 14), parseAt(rootAfter, "CKV_3", 54)
		if m1.Anchor != "module.vpc" || m1.PrimaryKey != m2.PrimaryKey || m1.DetailHash != m2.DetailHash {
			t.Fatalf("module block invariance failed: %+v vs %+v", m1, m2)
		}
	})

	t.Run("oversized tf file and escaping symlink fail closed", func(t *testing.T) {
		bigTF := strings.Repeat("# a\n", int(MaxYAMLBytes)/4+100)
		bigRoot := writeTempWorkflow(t, "infra/big.tf", bigTF)
		_, _, err := ext.ExtractAnchor(AnchorContext{
			Tool:     "checkov",
			RuleID:   "CKV_1",
			File:     "infra/big.tf",
			Span:     model.SourceSpan{StartLine: 1},
			RepoRoot: bigRoot,
		})
		if !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
		}

		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "secret.tf")
		if err := os.WriteFile(outsideFile, []byte(`resource "a" "b" {}`), 0o600); err != nil {
			t.Fatal(err)
		}
		repoRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repoRoot, "infra"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(repoRoot, "infra", "escape.tf")
		if err := os.Symlink(outsideFile, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks require elevated privileges on Windows: %v", err)
			}
			t.Fatal(err)
		}
		_, _, err = ext.ExtractAnchor(AnchorContext{
			Tool:     "checkov",
			RuleID:   "CKV_1",
			File:     "infra/escape.tf",
			Span:     model.SourceSpan{StartLine: 1},
			RepoRoot: repoRoot,
		})
		if !errors.Is(err, ErrPathTraversal) {
			t.Fatalf("expected ErrPathTraversal, got %v", err)
		}
	})
}

func TestParseCheckovJSONFormatsAndFallbacks(t *testing.T) {
	singleObj := `{
  "check_type": "terraform",
  "results": {
    "failed_checks": [
      {
        "check_id": "CKV_AWS_20",
        "check_name": "S3 Bucket has an ACL defined which allows public READ access",
        "file_path": "/infra/s3.tf",
        "repo_file_path": "infra/s3.tf",
        "file_line_range": [10, 15],
        "resource": "aws_s3_bucket.public",
        "severity": "HIGH",
        "code_block": [[10, "resource \"aws_s3_bucket\" \"public\" {"], [11, "  acl = \"public-read\""], [15, "}"]]
      }
    ]
  }
}`
	pSingle, err := ParseCheckovJSON(strings.NewReader(singleObj), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseCheckovJSON(single) error: %v", err)
	}
	if pSingle.TotalResults != 1 || len(pSingle.Findings) != 1 {
		t.Fatalf("unexpected counts: total=%d len=%d", pSingle.TotalResults, len(pSingle.Findings))
	}
	f := pSingle.Findings[0]
	if f.PrimaryKey != "checkov|CKV_AWS_20|infra/s3.tf|aws_s3_bucket.public" || f.Severity != model.SeverityHigh || f.WeakAnchor {
		t.Fatalf("unexpected finding: %+v", f)
	}

	multiArray := `[
  {
    "check_type": "kubernetes",
    "results": {
      "failed_checks": [
        {
          "check_id": "CKV_K8S_8",
          "check_name": "Liveness Probe Should be Configured",
          "repo_file_path": "k8s/deploy.yaml",
          "file_line_range": [1, 20],
          "resource": "Deployment.default.api",
          "code_block": [[1, "kind: Deployment"]]
        },
        {
          "check_id": "CKV_DOCKER_2",
          "check_name": "Ensure that HEALTHCHECK instructions have been added",
          "repo_file_path": "Dockerfile",
          "file_line_range": [1, 3],
          "resource": "",
          "severity": "LOW",
          "code_block": [[1, "FROM alpine:3.19"], [2, "RUN apk add curl"]]
        },
        {
          "check_id": "CKV_DOCKER_3",
          "check_name": "Ensure non-root user",
          "repo_file_path": "Dockerfile",
          "file_line_range": [],
          "resource": "",
          "severity": "CRITICAL"
        }
      ]
    }
  }
]`
	pArr, err := ParseCheckovJSON(strings.NewReader(multiArray), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseCheckovJSON(array) error: %v", err)
	}
	if pArr.TotalResults != 3 || len(pArr.Findings) != 3 {
		t.Fatalf("unexpected counts: total=%d len=%d", pArr.TotalResults, len(pArr.Findings))
	}
	// Deterministic sort order: CKV_DOCKER_2 < CKV_DOCKER_3 < CKV_K8S_8
	if pArr.Findings[0].RuleID != "CKV_DOCKER_2" || !strings.HasPrefix(pArr.Findings[0].Anchor, "ctx:") || pArr.Findings[0].WeakAnchor {
		t.Fatalf("Findings[0] = %+v, want CKV_DOCKER_2 with ctx: non-weak anchor", pArr.Findings[0])
	}
	if pArr.Findings[1].RuleID != "CKV_DOCKER_3" || pArr.Findings[1].Anchor != "ordinal:1" || !pArr.Findings[1].WeakAnchor || pArr.Findings[1].Severity != model.SeverityCritical {
		t.Fatalf("Findings[1] = %+v, want CKV_DOCKER_3 with ordinal:1 weak anchor", pArr.Findings[1])
	}
	if pArr.Findings[2].RuleID != "CKV_K8S_8" || pArr.Findings[2].Anchor != "Deployment.default.api" || pArr.Findings[2].Severity != model.SeverityMedium {
		t.Fatalf("Findings[2] = %+v, want CKV_K8S_8 with default medium severity", pArr.Findings[2])
	}
}

func TestParseCheckovJSONHostileAndSanitization(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		opts    ParseOptions
		wantErr error
	}{
		{
			name:    "malformed JSON",
			payload: `{bad`,
			wantErr: ErrInvalidCheckovJSON,
		},
		{
			name:    "empty payload",
			payload: `   `,
			wantErr: ErrInvalidCheckovJSON,
		},
		{
			name:    "missing check_id",
			payload: `{"check_type":"terraform","results":{"failed_checks":[{"repo_file_path":"a.tf"}]}}`,
			wantErr: ErrInvalidCheckovJSON,
		},
		{
			name:    "negative line range",
			payload: `{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_1","repo_file_path":"a.tf","file_line_range":[-1,5]}]}}`,
			wantErr: ErrInvalidCheckovJSON,
		},
		{
			name:    "path traversal",
			payload: `{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_1","repo_file_path":"../../etc/passwd","file_line_range":[1,2]}]}}`,
			wantErr: ErrPathTraversal,
		},
		{
			name:    "oversized payload",
			payload: `{"check_type":"terraform","results":{"failed_checks":[]}}` + strings.Repeat(" ", 256),
			opts:    ParseOptions{Limits: Limits{MaxSARIFBytes: 64, MaxResults: 10, MaxYAMLBytes: MaxYAMLBytes, MaxStringLen: MaxStringLen}},
			wantErr: ErrPayloadTooLarge,
		},
		{
			name: "result limit exceeded",
			payload: `[
  {"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_1","repo_file_path":"a.tf"}]}},
  {"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_2","repo_file_path":"b.tf"}]}}
]`,
			opts:    ParseOptions{Limits: Limits{MaxSARIFBytes: DefaultMaxSARIFBytes, MaxResults: 1, MaxYAMLBytes: MaxYAMLBytes, MaxStringLen: MaxStringLen}},
			wantErr: ErrResultLimitExceeded,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCheckovJSON(strings.NewReader(tc.payload), tc.opts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseCheckovJSON() err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Pipe '|' injection in resource and check_id is sanitized cleanly
	pipePayload := `{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV|1","repo_file_path":"main.tf","resource":"aws_s3_bucket|evil\nname","file_line_range":[1,2]}]}}`
	parsed, err := ParseCheckovJSON(strings.NewReader(pipePayload), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseCheckovJSON(pipe) unexpected error: %v", err)
	}
	if _, _, _, _, err := parsed.Findings[0].PrimaryKey.Parse(); err != nil {
		t.Fatalf("PrimaryKey.Parse() failed after sanitization: %v", err)
	}
}
