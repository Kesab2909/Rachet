package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
	"github.com/Kesab2909/ratchet/internal/rules"
)

var shaPinnedUsesRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$`)

func TestTemplatesPolicyAndWaiversValid(t *testing.T) {
	root := findRepoRoot(t)

	polBytes, err := os.ReadFile(filepath.Join(root, "templates", "ratchet.yml"))
	if err != nil {
		t.Fatalf("read templates/ratchet.yml: %v", err)
	}
	pol, err := policy.ParsePolicy(polBytes)
	if err != nil {
		t.Fatalf("policy.ParsePolicy(templates/ratchet.yml) failed: %v", err)
	}
	if pol.Version != 2 || pol.DefaultMode != model.ModeShadow || pol.FailOn != model.SeverityHigh {
		t.Fatalf("unexpected starter policy defaults: %+v", pol)
	}

	waivBytes, err := os.ReadFile(filepath.Join(root, "templates", "waivers.yml"))
	if err != nil {
		t.Fatalf("read templates/waivers.yml: %v", err)
	}
	wf, err := policy.ParseWaivers(waivBytes, time.Now().UTC())
	if err != nil {
		t.Fatalf("policy.ParseWaivers(templates/waivers.yml) failed: %v", err)
	}
	if wf.Version != 1 || len(wf.Waivers) != 0 {
		t.Fatalf("unexpected starter waivers: %+v", wf)
	}

	coBytes, err := os.ReadFile(filepath.Join(root, "templates", "CODEOWNERS.ratchet"))
	if err != nil {
		t.Fatalf("read templates/CODEOWNERS.ratchet: %v", err)
	}
	coText := string(coBytes)
	if !strings.Contains(coText, "/.ratchet.yml") || !strings.Contains(coText, "/.github/ratchet/") {
		t.Fatalf("CODEOWNERS.ratchet missing required protected paths: %q", coText)
	}

	glBytes, err := os.ReadFile(filepath.Join(root, "templates", "gitlab-ci.yml"))
	if err != nil {
		t.Fatalf("read templates/gitlab-ci.yml: %v", err)
	}
	var glDoc map[string]any
	if err := yaml.Unmarshal(glBytes, &glDoc); err != nil {
		t.Fatalf("yaml.Unmarshal(templates/gitlab-ci.yml) failed: %v", err)
	}
	if !strings.Contains(string(glBytes), "ratchet check") {
		t.Fatal("templates/gitlab-ci.yml must invoke ratchet check")
	}
}

func TestActionYAMLSecurityAndStructure(t *testing.T) {
	root := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "action", "action.yml"))
	if err != nil {
		t.Fatalf("read action/action.yml: %v", err)
	}

	var doc struct {
		Name    string         `yaml:"name"`
		Inputs  map[string]any `yaml:"inputs"`
		Outputs map[string]any `yaml:"outputs"`
		Runs    struct {
			Using string `yaml:"using"`
			Steps []struct {
				Uses string `yaml:"uses"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal(action/action.yml) failed: %v", err)
	}
	if doc.Runs.Using != "composite" {
		t.Fatalf("action.yml runs.using = %q, want composite", doc.Runs.Using)
	}
	for _, requiredOut := range []string{"exit_code", "verdict", "decision_hash", "receipt_path", "sarif_path"} {
		if _, ok := doc.Outputs[requiredOut]; !ok {
			t.Errorf("action.yml missing output %q", requiredOut)
		}
	}
	for i, step := range doc.Runs.Steps {
		if strings.Contains(step.Run, "${{ inputs.") || strings.Contains(step.Run, "${{inputs.") {
			t.Fatalf("security violation: action.yml step[%d] interpolates ${{ inputs.* }} directly in run:", i)
		}
		if step.Uses != "" && !shaPinnedUsesRe.MatchString(step.Uses) {
			t.Fatalf("action.yml step[%d] uses=%q is not pinned to a 40-char commit SHA", i, step.Uses)
		}
	}
}

func TestWorkflowTemplatesPassR001AndSHAPinning(t *testing.T) {
	root := findRepoRoot(t)
	tmpRepo := t.TempDir()

	workflows := []string{
		"github-workflow-pr.yml",
		"github-workflow-monthly-evidence.yml",
	}

	for _, name := range workflows {
		raw, err := os.ReadFile(filepath.Join(root, "templates", name))
		if err != nil {
			t.Fatalf("read templates/%s: %v", name, err)
		}

		var wf struct {
			Jobs map[string]struct {
				Steps []struct {
					Uses string `yaml:"uses"`
					Run  string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("yaml.Unmarshal(templates/%s) failed: %v", name, err)
		}
		if len(wf.Jobs) == 0 {
			t.Fatalf("templates/%s has no jobs", name)
		}
		for jobName, job := range wf.Jobs {
			for i, step := range job.Steps {
				if step.Uses != "" && !strings.HasPrefix(step.Uses, "./") && !shaPinnedUsesRe.MatchString(step.Uses) {
					t.Fatalf("templates/%s job %q step[%d] uses=%q is not pinned to a 40-char commit SHA", name, jobName, i, step.Uses)
				}
			}
		}

		dest := filepath.Join(tmpRepo, ".github", "workflows", name)
		writeTestFile(t, dest, string(raw))
	}

	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001 findings on workflow templates, got %+v", parsed.Findings)
	}
}
