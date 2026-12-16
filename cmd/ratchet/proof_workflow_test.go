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

func TestProofWorkflowContractAndSecurity(t *testing.T) {
	root := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "proof.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/proof.yml: %v", err)
	}

	var docNode yaml.Node
	if err := yaml.Unmarshal(raw, &docNode); err != nil {
		t.Fatalf("yaml.Unmarshal(proof.yml) into Node failed: %v", err)
	}
	if docNode.Kind != yaml.DocumentNode || len(docNode.Content) == 0 {
		t.Fatal("proof.yml must be a non-empty YAML document")
	}

	topMap := docNode.Content[0]
	permNode := findYAMLMapValue(topMap, "permissions")
	if permNode == nil || permNode.Kind != yaml.MappingNode || len(permNode.Content) != 0 {
		t.Fatal("proof.yml must declare top-level permissions: {}")
	}

	onNode := findYAMLMapValue(topMap, "on")
	if onNode == nil || onNode.Kind != yaml.MappingNode {
		t.Fatal("proof.yml must declare on: trigger mapping")
	}
	for _, reqTrig := range []string{"push", "pull_request", "workflow_dispatch"} {
		if findYAMLMapValue(onNode, reqTrig) == nil {
			t.Fatalf("proof.yml missing required trigger %q", reqTrig)
		}
	}

	var wf struct {
		Jobs map[string]struct {
			If             string            `yaml:"if"`
			Needs          []string          `yaml:"needs"`
			TimeoutMinutes int               `yaml:"timeout-minutes"`
			Permissions    map[string]string `yaml:"permissions"`
			Steps          []struct {
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
				Run  string         `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("yaml.Unmarshal(proof.yml) failed: %v", err)
	}

	if len(wf.Jobs) != 2 {
		t.Fatalf("proof.yml job count = %d, want 2", len(wf.Jobs))
	}

	rawLower := strings.ToLower(string(raw))
	for _, forbidden := range []string{"aws_access_key_id", "aws_secret_access_key", "aws-access-key-id", "aws-secret-access-key", "secrets."} {
		if strings.Contains(rawLower, forbidden) {
			t.Fatalf("proof.yml must not reference static AWS credential or secret %q (main-only OIDC)", forbidden)
		}
	}

	forbiddenRunExprs := []string{
		"${{ inputs.",
		"${{inputs.",
		"${{ vars.",
		"${{vars.",
		"${{ secrets.",
		"${{secrets.",
		"${{ github.event.",
		"${{github.event.",
		"${{ github.sha",
		"${{github.sha",
	}

	jobSpecs := []struct {
		name         string
		wantPerms    map[string]string
		wantIfSubstr string
		wantNeeds    string
		wantRunSnips []string
	}{
		{
			name:      "run-proof-and-benchmark",
			wantPerms: map[string]string{"contents": "read"},
			wantRunSnips: []string{
				"make build",
				"./proof/run_proof.sh",
				"./proof/benchmark.sh --out /tmp/ratchet-proof/benchmark-results.json",
				"sha256sum",
				"SHA256SUMS",
			},
		},
		{
			name:         "publish-proof-evidence",
			wantPerms:    map[string]string{"contents": "read", "id-token": "write"},
			wantIfSubstr: "github.event_name == 'push' && github.ref == 'refs/heads/main'",
			wantNeeds:    "run-proof-and-benchmark",
			wantRunSnips: []string{
				"sha256sum -c SHA256SUMS",
				"RATCHET_EVIDENCE_BUCKET",
				"skipping S3 proof evidence upload",
			},
		},
	}

	for _, js := range jobSpecs {
		t.Run("job_"+js.name, func(t *testing.T) {
			job, ok := wf.Jobs[js.name]
			if !ok {
				t.Fatalf("missing job %q", js.name)
			}
			if job.TimeoutMinutes <= 0 || job.TimeoutMinutes > 60 {
				t.Fatalf("job %q timeout-minutes = %d, want in [1, 60]", js.name, job.TimeoutMinutes)
			}
			if len(job.Permissions) != len(js.wantPerms) {
				t.Fatalf("job %q permissions = %+v, want %+v", js.name, job.Permissions, js.wantPerms)
			}
			for k, v := range js.wantPerms {
				if job.Permissions[k] != v {
					t.Fatalf("job %q permission %q = %q, want %q", js.name, k, job.Permissions[k], v)
				}
			}
			if js.wantIfSubstr != "" && !strings.Contains(job.If, js.wantIfSubstr) {
				t.Fatalf("job %q if=%q must contain %q", js.name, job.If, js.wantIfSubstr)
			}
			if js.wantNeeds != "" {
				foundNeed := false
				for _, n := range job.Needs {
					if n == js.wantNeeds {
						foundNeed = true
						break
					}
				}
				if !foundNeed {
					t.Fatalf("job %q needs=%v must include %q", js.name, job.Needs, js.wantNeeds)
				}
			}

			var allRuns strings.Builder
			for i, step := range job.Steps {
				if step.Uses != "" {
					if !shaPinnedUsesRe.MatchString(step.Uses) {
						t.Fatalf("job %q step[%d] uses=%q is not pinned to a 40-char commit SHA", js.name, i, step.Uses)
					}
					if strings.HasPrefix(step.Uses, "actions/checkout@") {
						if pc, ok := step.With["persist-credentials"]; !ok || pc != false {
							t.Fatalf("job %q step[%d] actions/checkout must set persist-credentials: false", js.name, i)
						}
					}
					if strings.HasPrefix(step.Uses, "actions/setup-") {
						if cv, ok := step.With["cache"]; !ok || cv != false {
							t.Fatalf("job %q step[%d] %s must set cache: false", js.name, i, step.Uses)
						}
					}
					if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
						if rd, ok := step.With["retention-days"]; !ok || rd != 14 {
							t.Fatalf("job %q step[%d] upload-artifact retention-days = %v, want 14", js.name, i, rd)
						}
					}
				}
				if step.Run != "" {
					allRuns.WriteString(step.Run)
					allRuns.WriteByte('\n')
					for _, bad := range forbiddenRunExprs {
						if strings.Contains(step.Run, bad) {
							t.Fatalf("job %q step[%d] interpolates %q directly in run:", js.name, i, bad)
						}
					}
				}
			}
			runsText := allRuns.String()
			for _, snip := range js.wantRunSnips {
				if !strings.Contains(runsText, snip) {
					t.Fatalf("job %q missing required run snippet %q", js.name, snip)
				}
			}
		})
	}

	tmpRepo := t.TempDir()
	writeTestFile(t, filepath.Join(tmpRepo, ".github", "workflows", "proof.yml"), string(raw))
	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
		R004: rules.R004Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001, R004) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001/R004 findings on proof.yml, got %+v", parsed.Findings)
	}
}
