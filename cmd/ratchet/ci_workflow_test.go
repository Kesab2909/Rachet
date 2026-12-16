package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/rules"
)

var untrustedRunExprRe = regexp.MustCompile(`\$\{\{\s*(inputs\.|github\.event\.|github\.head_ref\b|github\.base_ref\b)`)

func discoverYAMLFiles(dir string) ([]string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}

	var files []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yml" || ext == ".yaml" {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", dir, err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .yml/.yaml files found in %s", dir)
	}
	return files, nil
}

func validateWorkflowOrActionYAML(relPath string, raw []byte, isWorkflow bool) []string {
	var docNode yaml.Node
	if err := yaml.Unmarshal(raw, &docNode); err != nil {
		return []string{fmt.Sprintf("%s: invalid YAML: %v", relPath, err)}
	}
	if docNode.Kind != yaml.DocumentNode || len(docNode.Content) == 0 {
		return []string{fmt.Sprintf("%s: empty YAML document", relPath)}
	}
	rootMap := docNode.Content[0]
	if rootMap.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("%s: root YAML node must be a mapping", relPath)}
	}

	var violations []string

	if isWorkflow {
		permNode := findYAMLMapValue(rootMap, "permissions")
		if permNode == nil {
			violations = append(violations, fmt.Sprintf("%s: missing required top-level permissions: {}", relPath))
		} else if permNode.Kind != yaml.MappingNode || len(permNode.Content) != 0 {
			violations = append(violations, fmt.Sprintf("%s: top-level permissions must be empty {}", relPath))
		}

		jobsNode := findYAMLMapValue(rootMap, "jobs")
		if jobsNode == nil || jobsNode.Kind != yaml.MappingNode || len(jobsNode.Content) == 0 {
			violations = append(violations, fmt.Sprintf("%s: workflow must define at least one job", relPath))
			return violations
		}

		for i := 0; i+1 < len(jobsNode.Content); i += 2 {
			jobName := jobsNode.Content[i].Value
			jobNode := jobsNode.Content[i+1]
			if jobNode.Kind != yaml.MappingNode {
				violations = append(violations, fmt.Sprintf("%s: job %q must be a mapping", relPath, jobName))
				continue
			}

			timeoutNode := findYAMLMapValue(jobNode, "timeout-minutes")
			if timeoutNode == nil || timeoutNode.Kind != yaml.ScalarNode {
				violations = append(violations, fmt.Sprintf("%s: job %q missing explicit timeout-minutes", relPath, jobName))
			} else {
				tv, err := strconv.Atoi(strings.TrimSpace(timeoutNode.Value))
				if err != nil || tv < 1 || tv > 60 {
					violations = append(violations, fmt.Sprintf("%s: job %q timeout-minutes=%q must be integer in [1, 60]", relPath, jobName, timeoutNode.Value))
				}
			}

			stepsNode := findYAMLMapValue(jobNode, "steps")
			if stepsNode != nil && stepsNode.Kind == yaml.SequenceNode {
				violations = append(violations, validateStepsNode(fmt.Sprintf("%s job %q", relPath, jobName), stepsNode)...)
			}
		}
	} else {
		runsNode := findYAMLMapValue(rootMap, "runs")
		if runsNode != nil && runsNode.Kind == yaml.MappingNode {
			stepsNode := findYAMLMapValue(runsNode, "steps")
			if stepsNode != nil && stepsNode.Kind == yaml.SequenceNode {
				violations = append(violations, validateStepsNode(relPath, stepsNode)...)
			}
		}
	}

	return violations
}

func validateStepsNode(ctxLabel string, stepsNode *yaml.Node) []string {
	var violations []string
	for idx, stepNode := range stepsNode.Content {
		if stepNode.Kind != yaml.MappingNode {
			continue
		}
		if runNode := findYAMLMapValue(stepNode, "run"); runNode != nil && runNode.Value != "" {
			if untrustedRunExprRe.MatchString(runNode.Value) {
				violations = append(violations, fmt.Sprintf("%s step[%d]: untrusted expression interpolation in run: (must pass via env:)", ctxLabel, idx))
			}
		}
		if usesNode := findYAMLMapValue(stepNode, "uses"); usesNode != nil && usesNode.Value != "" {
			usesVal := strings.TrimSpace(usesNode.Value)
			if !strings.HasPrefix(usesVal, "./") && !strings.HasPrefix(usesVal, "docker://") {
				if !shaPinnedUsesRe.MatchString(usesVal) {
					violations = append(violations, fmt.Sprintf("%s step[%d]: uses=%q is not pinned to a 40-char commit SHA", ctxLabel, idx, usesVal))
				}
			}
			if strings.HasPrefix(usesVal, "actions/checkout@") {
				withNode := findYAMLMapValue(stepNode, "with")
				pcNode := findYAMLMapValue(withNode, "persist-credentials")
				if pcNode == nil || strings.TrimSpace(pcNode.Value) != "false" {
					violations = append(violations, fmt.Sprintf("%s step[%d]: actions/checkout must set persist-credentials: false", ctxLabel, idx))
				}
			}
		}
	}
	return violations
}

func TestRepositoryWorkflowsAndActionsSecurityInvariants(t *testing.T) {
	root := findRepoRoot(t)
	tmpRepo := t.TempDir()

	dirs := []struct {
		relDir     string
		isWorkflow bool
	}{
		{relDir: filepath.Join(".github", "workflows"), isWorkflow: true},
		{relDir: "action", isWorkflow: false},
	}

	for _, d := range dirs {
		absDir := filepath.Join(root, d.relDir)
		files, err := discoverYAMLFiles(absDir)
		if err != nil {
			t.Fatalf("discoverYAMLFiles(%s): %v", d.relDir, err)
		}
		for _, absPath := range files {
			relPath, err := filepath.Rel(root, absPath)
			if err != nil {
				t.Fatalf("filepath.Rel(%s): %v", absPath, err)
			}
			raw, err := os.ReadFile(absPath)
			if err != nil {
				t.Fatalf("read %s: %v", relPath, err)
			}
			if violations := validateWorkflowOrActionYAML(filepath.ToSlash(relPath), raw, d.isWorkflow); len(violations) > 0 {
				t.Errorf("security invariant violations in %s:\n  %s", relPath, strings.Join(violations, "\n  "))
			}
			rawLower := strings.ToLower(string(raw))
			for _, forbidden := range []string{"aws_access_key_id", "aws_secret_access_key", "aws-access-key-id", "aws-secret-access-key"} {
				if strings.Contains(rawLower, forbidden) {
					t.Errorf("static AWS credential reference %q is forbidden in %s (OIDC-only)", forbidden, relPath)
				}
			}
			writeTestFile(t, filepath.Join(tmpRepo, relPath), string(raw))
		}
	}

	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
		R004: rules.R004Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001, R004) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001/R004 findings across all workflows/actions, got %+v", parsed.Findings)
	}

	ciRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/ci.yml: %v", err)
	}
	ciText := string(ciRaw)
	for _, want := range []string{
		"go mod tidy",
		"git diff --exit-code go.mod go.sum",
		"cross-os-determinism:",
		"ubuntu-latest",
		"macos-latest",
		"windows-latest",
		"verify-cross-os-decision-hash:",
		"needs: cross-os-determinism",
		"GITHUB_STEP_SUMMARY",
		"0c5f656106c430748858ae459c41c9eed09a1e01e5f42015d80c8fe34740d173",
	} {
		if !strings.Contains(ciText, want) {
			t.Fatalf(".github/workflows/ci.yml missing required invariant %q", want)
		}
	}
}

func TestStaticWorkflowSecurityLinterRejectsViolations(t *testing.T) {
	validSHA := "11d5960a326750d5838078e36cf38b85af677262"

	tests := []struct {
		name       string
		isWorkflow bool
		yamlBody   string
		wantSubstr string
	}{
		{
			name:       "malformed_yaml",
			isWorkflow: true,
			yamlBody:   "name: bad\non: [push\n",
			wantSubstr: "invalid YAML",
		},
		{
			name:       "missing_top_level_permissions",
			isWorkflow: true,
			yamlBody: fmt.Sprintf(`name: test
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@%s
        with:
          persist-credentials: false
`, validSHA),
			wantSubstr: "missing required top-level permissions",
		},
		{
			name:       "non_empty_top_level_permissions",
			isWorkflow: true,
			yamlBody: fmt.Sprintf(`name: test
on: [push]
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@%s
        with:
          persist-credentials: false
`, validSHA),
			wantSubstr: "top-level permissions must be empty",
		},
		{
			name:       "untrusted_inputs_in_run",
			isWorkflow: true,
			yamlBody: `name: test
on: [workflow_call]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "${{ inputs.target }}"
`,
			wantSubstr: "untrusted expression interpolation in run:",
		},
		{
			name:       "untrusted_github_event_in_run",
			isWorkflow: true,
			yamlBody: `name: test
on: [pull_request]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`,
			wantSubstr: "untrusted expression interpolation in run:",
		},
		{
			name:       "untrusted_head_ref_in_run",
			isWorkflow: true,
			yamlBody: `name: test
on: [pull_request]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "${{ github.head_ref }}"
`,
			wantSubstr: "untrusted expression interpolation in run:",
		},
		{
			name:       "checkout_missing_persist_credentials",
			isWorkflow: true,
			yamlBody: fmt.Sprintf(`name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@%s
`, validSHA),
			wantSubstr: "persist-credentials: false",
		},
		{
			name:       "checkout_true_persist_credentials",
			isWorkflow: true,
			yamlBody: fmt.Sprintf(`name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@%s
        with:
          persist-credentials: true
`, validSHA),
			wantSubstr: "persist-credentials: false",
		},
		{
			name:       "missing_timeout_minutes",
			isWorkflow: true,
			yamlBody: `name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`,
			wantSubstr: "missing explicit timeout-minutes",
		},
		{
			name:       "zero_timeout_minutes",
			isWorkflow: true,
			yamlBody: `name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 0
    steps:
      - run: echo ok
`,
			wantSubstr: "must be integer in [1, 60]",
		},
		{
			name:       "excessive_timeout_minutes",
			isWorkflow: true,
			yamlBody: `name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 61
    steps:
      - run: echo ok
`,
			wantSubstr: "must be integer in [1, 60]",
		},
		{
			name:       "mutable_tag_pin",
			isWorkflow: true,
			yamlBody: `name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
`,
			wantSubstr: "not pinned to a 40-char commit SHA",
		},
		{
			name:       "short_sha_pin",
			isWorkflow: true,
			yamlBody: `name: test
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a
        with:
          persist-credentials: false
`,
			wantSubstr: "not pinned to a 40-char commit SHA",
		},
		{
			name:       "composite_action_inputs_in_run",
			isWorkflow: false,
			yamlBody: `name: Bad Action
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ inputs.target }}"
`,
			wantSubstr: "untrusted expression interpolation in run:",
		},
		{
			name:       "composite_action_unpinned_uses",
			isWorkflow: false,
			yamlBody: `name: Bad Action
runs:
  using: composite
  steps:
    - uses: actions/upload-artifact@v4
`,
			wantSubstr: "not pinned to a 40-char commit SHA",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations := validateWorkflowOrActionYAML("fixture.yml", []byte(tc.yamlBody), tc.isWorkflow)
			if len(violations) == 0 {
				t.Fatalf("expected violation containing %q, got 0 violations", tc.wantSubstr)
			}
			joined := strings.Join(violations, "\n")
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Fatalf("violations = %q, want substring %q", joined, tc.wantSubstr)
			}
		})
	}

	t.Run("r004_rejects_uncontained_ai_agent_with_write_perms", func(t *testing.T) {
		tmpRepo := t.TempDir()
		wf := fmt.Sprintf(`name: Agent
on: [pull_request]
permissions: {}
jobs:
  agent:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: anthropics/claude-code-action@%s
`, validSHA)
		writeTestFile(t, filepath.Join(tmpRepo, ".github", "workflows", "agent.yml"), wf)
		parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
			R001: rules.R001Config{Enabled: true},
			R004: rules.R004Config{Enabled: true, Containment: []string{"step-security/harden-runner"}},
		}, ingest.DefaultRegistry())
		if err != nil {
			t.Fatalf("rules.Evaluate failed: %v", err)
		}
		if len(parsed.Findings) == 0 {
			t.Fatal("expected R004 finding for uncontained AI agent with write permissions, got 0")
		}
	})
}
