package rules

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/ingest"
)

func TestRulePackOffByDefault(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "infra/iam.tf", `
resource "aws_iam_role" "ci" {
  assume_role_policy = jsonencode({
    Statement = [{
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:org/repo:*"
        }
      }
    }]
  })
}
`)
	writeRepoFile(t, root, ".github/workflows/agent.yml", `
on: pull_request
permissions:
  id-token: write
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`)

	var cfg RulePackConfig
	if cfg.AnyEnabled() {
		t.Fatal("default RulePackConfig.AnyEnabled() = true, want false")
	}

	parsed, err := Evaluate(root, cfg, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("Evaluate(off-by-default) unexpected error: %v", err)
	}
	if len(parsed.Findings) != 0 || parsed.TotalResults != 0 {
		t.Fatalf("expected 0 findings when rules are disabled, got %+v", parsed.Findings)
	}
}

func TestR001TerraformOIDC(t *testing.T) {
	tests := []struct {
		name          string
		tfContent     string
		wantCount     int
		wantAnchorSub string
	}{
		{
			name: "vulnerable aws_iam_role with StringLike on sub",
			tfContent: `
resource "aws_iam_role" "ci" {
  name = "ci-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:Kesab2909/*"
        }
      }
    }]
  })
}
`,
			wantCount:     1,
			wantAnchorSub: "aws_iam_role.ci",
		},
		{
			name: "vulnerable aws_iam_policy_document with StringEquals on sub only",
			tfContent: `
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:Kesab2909/ratchet:ref:refs/heads/main"]
    }
  }
}
`,
			wantCount:     1,
			wantAnchorSub: "data.aws_iam_policy_document.trust",
		},
		{
			name: "hardened aws_iam_role with repository_id",
			tfContent: `
resource "aws_iam_role" "ci_hardened" {
  name = "ci-hardened"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:repository_id" = "123456789"
        }
      }
    }]
  })
}
`,
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, "infra/oidc.tf", tc.tfContent)

			parsed, err := Evaluate(root, RulePackConfig{R001: R001Config{Enabled: true}}, ingest.DefaultRegistry())
			if err != nil {
				t.Fatalf("Evaluate() unexpected error: %v", err)
			}
			if len(parsed.Findings) != tc.wantCount {
				t.Fatalf("len(Findings) = %d, want %d (%+v)", len(parsed.Findings), tc.wantCount, parsed.Findings)
			}
			if tc.wantCount > 0 {
				f := parsed.Findings[0]
				if err := f.Validate(); err != nil {
					t.Fatalf("Finding.Validate() failed: %v", err)
				}
				if f.RuleID != "R001" || !strings.Contains(f.Anchor, tc.wantAnchorSub) {
					t.Fatalf("unexpected finding: %+v", f)
				}
			}
		})
	}
}

func TestR001WorkflowConfigureAWSCredentials(t *testing.T) {
	tests := []struct {
		name      string
		workflow  string
		wantCount int
	}{
		{
			name: "missing role-session-name is flagged",
			workflow: `
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci
          aws-region: us-east-1
`,
			wantCount: 1,
		},
		{
			name: "explicit role-session-name passes",
			workflow: `
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci
          aws-region: us-east-1
          role-session-name: ratchet-${{ github.run_id }}
`,
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, ".github/workflows/deploy.yml", tc.workflow)

			parsed, err := Evaluate(root, RulePackConfig{R001: R001Config{Enabled: true}}, ingest.DefaultRegistry())
			if err != nil {
				t.Fatalf("Evaluate() unexpected error: %v", err)
			}
			if len(parsed.Findings) != tc.wantCount {
				t.Fatalf("len(Findings) = %d, want %d (%+v)", len(parsed.Findings), tc.wantCount, parsed.Findings)
			}
			if tc.wantCount > 0 {
				f := parsed.Findings[0]
				if f.RuleID != "R001" || !strings.Contains(f.Anchor, "jobs.deploy.steps[") {
					t.Fatalf("unexpected finding: %+v", f)
				}
			}
		})
	}
}

func TestR004AIAgentContainment(t *testing.T) {
	tests := []struct {
		name        string
		workflow    string
		containment []string
		wantCount   int
	}{
		{
			name: "read-only permissions passes",
			workflow: `
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`,
			containment: nil,
			wantCount:   0,
		},
		{
			name: "id-token write with empty containment is flagged",
			workflow: `
on: pull_request
permissions:
  id-token: write
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`,
			containment: []string{},
			wantCount:   1,
		},
		{
			name: "pull-requests write with approved containment action (@sha) passes",
			workflow: `
on: pull_request
jobs:
  gemini:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: Kesab2909/cellblock-action@0123456789abcdef0123456789abcdef01234567
      - uses: google-github-actions/run-gemini-cli@v0
`,
			containment: []string{"Kesab2909/cellblock-action"},
			wantCount:   0,
		},
		{
			name: "write-all permission with codex-action and no containment is flagged",
			workflow: `
on: pull_request
permissions: write-all
jobs:
  codex:
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@v1
`,
			containment: []string{"Kesab2909/cellblock-action"},
			wantCount:   1,
		},
		{
			name: "setup actions (checkout/setup-go) never satisfy R004 containment",
			workflow: `
on: pull_request
permissions:
  pull-requests: write
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff
      - uses: anthropics/claude-code-action@v1
`,
			containment: []string{"actions/checkout", "actions/setup-go"},
			wantCount:   1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, ".github/workflows/agent.yml", tc.workflow)

			cfg := RulePackConfig{
				R004: R004Config{
					Enabled:     true,
					Containment: tc.containment,
				},
			}

			sarifBytes, err := EvaluateToSARIF(root, cfg)
			if err != nil {
				t.Fatalf("EvaluateToSARIF() unexpected error: %v", err)
			}
			if !bytes.Contains(sarifBytes, []byte("does NOT verify runtime kernel enforcement")) {
				t.Fatalf("SARIF metadata missing honesty disclaimer: %s", string(sarifBytes))
			}

			parsed, err := Evaluate(root, cfg, ingest.DefaultRegistry())
			if err != nil {
				t.Fatalf("Evaluate() unexpected error: %v", err)
			}
			if len(parsed.Findings) != tc.wantCount {
				t.Fatalf("len(Findings) = %d, want %d (%+v)", len(parsed.Findings), tc.wantCount, parsed.Findings)
			}
			if tc.wantCount > 0 {
				f := parsed.Findings[0]
				if err := f.Validate(); err != nil {
					t.Fatalf("Finding.Validate() failed: %v", err)
				}
				if f.RuleID != "R004" {
					t.Fatalf("RuleID = %q, want R004", f.RuleID)
				}
			}
		})
	}
}

func TestRulePackHostileSymlinkAndOversizedFile(t *testing.T) {
	t.Run("oversized tf file fails closed", func(t *testing.T) {
		root := t.TempDir()
		writeRepoFile(t, root, "infra/huge.tf", strings.Repeat("# a\n", int(ingest.MaxYAMLBytes)/4+100))

		_, err := Evaluate(root, RulePackConfig{R001: R001Config{Enabled: true}}, ingest.DefaultRegistry())
		if !errors.Is(err, ingest.ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
		}
	})

	t.Run("escaping symlink fails closed", func(t *testing.T) {
		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "secret.tf")
		if err := os.WriteFile(outsideFile, []byte(`resource "aws_iam_role" "x" {}`), 0o600); err != nil {
			t.Fatal(err)
		}

		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "infra"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(root, "infra", "escape.tf")); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks require elevated privileges on Windows: %v", err)
			}
			t.Fatal(err)
		}

		_, err := Evaluate(root, RulePackConfig{R001: R001Config{Enabled: true}}, ingest.DefaultRegistry())
		if !errors.Is(err, ingest.ErrPathTraversal) {
			t.Fatalf("expected ErrPathTraversal, got %v", err)
		}
	})
}

func writeRepoFile(t *testing.T, root, relPOSIX, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relPOSIX))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
