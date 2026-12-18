package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/rules"
)

func TestReusableGateWorkflowContractAndSecurity(t *testing.T) {
	root := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "gate.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/gate.yml: %v", err)
	}

	var docNode yaml.Node
	if err := yaml.Unmarshal(raw, &docNode); err != nil {
		t.Fatalf("yaml.Unmarshal(gate.yml) into Node failed: %v", err)
	}
	if docNode.Kind != yaml.DocumentNode || len(docNode.Content) == 0 {
		t.Fatal("gate.yml must be a non-empty YAML document")
	}

	topMap := docNode.Content[0]
	permNode := findYAMLMapValue(topMap, "permissions")
	if permNode == nil || permNode.Kind != yaml.MappingNode || len(permNode.Content) != 0 {
		t.Fatal("gate.yml must declare top-level permissions: {}")
	}

	var wf struct {
		Name string `yaml:"name"`
		On   struct {
			WorkflowCall *struct {
				Inputs map[string]struct {
					Type     string `yaml:"type"`
					Required bool   `yaml:"required"`
					Default  any    `yaml:"default"`
				} `yaml:"inputs"`
				Secrets map[string]struct {
					Required bool `yaml:"required"`
				} `yaml:"secrets"`
				Outputs map[string]struct {
					Value string `yaml:"value"`
				} `yaml:"outputs"`
			} `yaml:"workflow_call"`
		} `yaml:"on"`
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress string `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]struct {
			Name           string            `yaml:"name"`
			If             string            `yaml:"if"`
			TimeoutMinutes int               `yaml:"timeout-minutes"`
			Permissions    map[string]string `yaml:"permissions"`
			Steps          []struct {
				Name string         `yaml:"name"`
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
				Env  map[string]any `yaml:"env"`
				Run  string         `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("yaml.Unmarshal(gate.yml) failed: %v", err)
	}

	if wf.On.WorkflowCall == nil {
		t.Fatal("gate.yml must trigger on workflow_call")
	}

	expectedInputs := []struct {
		name string
		typ  string
	}{
		{"target", "string"},
		{"policy_path", "string"},
		{"baseline_path", "string"},
		{"waivers_path", "string"},
		{"migration_map_path", "string"},
		{"version", "string"},
		{"enable_zizmor", "boolean"},
		{"enable_checkov", "boolean"},
		{"enable_trivy", "boolean"},
		{"enable_gitleaks", "boolean"},
		{"upload_sarif", "boolean"},
		{"comment", "boolean"},
	}
	for _, tc := range expectedInputs {
		t.Run("input_"+tc.name, func(t *testing.T) {
			in, ok := wf.On.WorkflowCall.Inputs[tc.name]
			if !ok {
				t.Fatalf("missing workflow_call input %q", tc.name)
			}
			if in.Type != tc.typ {
				t.Fatalf("input %q type = %q, want %q", tc.name, in.Type, tc.typ)
			}
			if in.Required {
				t.Fatalf("input %q should be optional (required: false)", tc.name)
			}
		})
	}

	for _, sec := range []string{"aws_access_key_id", "aws_secret_access_key"} {
		if _, ok := wf.On.WorkflowCall.Secrets[sec]; ok {
			t.Fatalf("gate.yml must not declare static AWS credential secret %q (OIDC-only)", sec)
		}
	}
	rawLower := strings.ToLower(string(raw))
	for _, forbidden := range []string{"aws_access_key_id", "aws_secret_access_key", "aws-access-key-id", "aws-secret-access-key", "configure-aws-credentials", "aws_region", "aws_role_arn", "evidence_bucket"} {
		if strings.Contains(rawLower, forbidden) {
			t.Fatalf("gate.yml must not reference cloud/AWS credential or input %q (keep gate.yml contents: read only)", forbidden)
		}
	}

	for _, out := range []string{"verdict", "decision_hash", "exit_code"} {
		o, ok := wf.On.WorkflowCall.Outputs[out]
		if !ok || strings.TrimSpace(o.Value) == "" {
			t.Fatalf("missing or empty workflow_call output %q", out)
		}
	}

	if !strings.Contains(wf.Concurrency.Group, "github.event.pull_request.number || github.ref") {
		t.Fatalf("unexpected concurrency group: %q", wf.Concurrency.Group)
	}
	if wf.Concurrency.CancelInProgress != "${{ github.event_name == 'pull_request' }}" {
		t.Fatalf("cancel-in-progress = %q, want pull_request-only cancellation", wf.Concurrency.CancelInProgress)
	}

	jobExpectations := []struct {
		name           string
		wantPerms      map[string]string
		wantIfContains []string
	}{
		{
			name:      "gate",
			wantPerms: map[string]string{"contents": "read"},
		},
		{
			name:           "upload-sarif",
			wantPerms:      map[string]string{"contents": "read", "security-events": "write"},
			wantIfContains: []string{"inputs.upload_sarif", "github.event.pull_request.head.repo.fork"},
		},
		{
			name:           "pr-comment",
			wantPerms:      map[string]string{"contents": "read", "pull-requests": "write"},
			wantIfContains: []string{"inputs.comment", "github.event_name == 'pull_request'", "github.event.pull_request.head.repo.fork", "dependabot"},
		},
	}

	if len(wf.Jobs) != len(jobExpectations) {
		t.Fatalf("gate.yml job count = %d, want %d", len(wf.Jobs), len(jobExpectations))
	}

	forbiddenRunInterpolations := []string{
		"${{ inputs.",
		"${{inputs.",
		"${{ secrets.",
		"${{secrets.",
		"${{ github.event.",
		"${{github.event.",
		"${{ github.base_ref",
		"${{github.base_ref",
		"${{ github.head_ref",
		"${{github.head_ref",
	}

	for _, je := range jobExpectations {
		t.Run("job_"+je.name, func(t *testing.T) {
			job, ok := wf.Jobs[je.name]
			if !ok {
				t.Fatalf("missing job %q", je.name)
			}
			if job.TimeoutMinutes <= 0 {
				t.Fatalf("job %q must set timeout-minutes > 0", je.name)
			}
			if len(job.Permissions) != len(je.wantPerms) {
				t.Fatalf("job %q permissions = %+v, want %+v", je.name, job.Permissions, je.wantPerms)
			}
			for k, v := range je.wantPerms {
				if job.Permissions[k] != v {
					t.Fatalf("job %q permission %q = %q, want %q", je.name, k, job.Permissions[k], v)
				}
			}
			for _, sub := range je.wantIfContains {
				if !strings.Contains(job.If, sub) {
					t.Fatalf("job %q if=%q must contain %q", je.name, job.If, sub)
				}
			}

			for i, step := range job.Steps {
				if step.Uses != "" {
					if !shaPinnedUsesRe.MatchString(step.Uses) {
						t.Fatalf("job %q step[%d] uses=%q is not pinned to a 40-char commit SHA", je.name, i, step.Uses)
					}
					if strings.HasPrefix(step.Uses, "actions/checkout@") {
						if pc, ok := step.With["persist-credentials"]; !ok || pc != false {
							t.Fatalf("job %q step[%d] actions/checkout must set persist-credentials: false", je.name, i)
						}
					}
					if strings.HasPrefix(step.Uses, "actions/setup-") {
						if cv, ok := step.With["cache"]; !ok || cv != false {
							t.Fatalf("job %q step[%d] %s must set cache: false", je.name, i, step.Uses)
						}
					}
				}
				for _, bad := range forbiddenRunInterpolations {
					if strings.Contains(step.Run, bad) {
						t.Fatalf("job %q step[%d] interpolates untrusted value %q directly in run:", je.name, i, bad)
					}
				}
			}
		})
	}

	tmpRepo := t.TempDir()
	writeTestFile(t, filepath.Join(tmpRepo, ".github", "workflows", "gate.yml"), string(raw))
	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
		R004: rules.R004Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001, R004) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001/R004 findings on gate.yml, got %+v", parsed.Findings)
	}
}
