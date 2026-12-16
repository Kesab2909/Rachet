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

func TestCIAndReleaseWorkflowsHardening(t *testing.T) {
	root := findRepoRoot(t)

	forbiddenRunInterpolations := []string{
		"${{ inputs.",
		"${{inputs.",
		"${{ secrets.",
		"${{secrets.",
		"${{ github.event.",
		"${{github.event.",
		"${{ github.ref_name",
		"${{github.ref_name",
		"${{ github.base_ref",
		"${{github.base_ref",
		"${{ github.head_ref",
		"${{github.head_ref",
	}

	workflowCases := []struct {
		name             string
		relPath          string
		expectedJobs     map[string]map[string]string
		requiredRunSnips []string
		requiredUsesPfx  []string
	}{
		{
			name:    "ci_workflow",
			relPath: filepath.Join(".github", "workflows", "ci.yml"),
			expectedJobs: map[string]map[string]string{
				"verify":                        {"contents": "read"},
				"cross-os-determinism":          {"contents": "read"},
				"verify-cross-os-decision-hash": {"contents": "read"},
			},
			requiredRunSnips: []string{
				"gofmt -s -l .",
				"go vet ./...",
				"go test -race -count=1 ./...",
				"make release-check",
				"proof/run_proof.sh",
				"zizmor .github/workflows/ action/",
			},
			requiredUsesPfx: []string{
				"actions/checkout@",
				"actions/setup-go@",
			},
		},
		{
			name:    "release_workflow",
			relPath: filepath.Join(".github", "workflows", "release.yml"),
			expectedJobs: map[string]map[string]string{
				"build-and-verify": {"contents": "read"},
				"publish-release": {
					"contents":     "write",
					"id-token":     "write",
					"attestations": "write",
				},
			},
			requiredRunSnips: []string{
				`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`,
				"make release-check",
				"make release-artifacts",
				"./bin/ratchet version --json",
				"proof/run_proof.sh",
				"sha256sum -c SHA256SUMS",
			},
			requiredUsesPfx: []string{
				"actions/checkout@",
				"actions/setup-go@",
				"actions/upload-artifact@",
				"actions/download-artifact@",
				"actions/attest-build-provenance@",
				"softprops/action-gh-release@",
			},
		},
	}

	tmpRepo := t.TempDir()

	for _, tc := range workflowCases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, tc.relPath))
			if err != nil {
				t.Fatalf("read %s: %v", tc.relPath, err)
			}

			var docNode yaml.Node
			if err := yaml.Unmarshal(raw, &docNode); err != nil {
				t.Fatalf("yaml.Unmarshal(%s) into Node failed: %v", tc.relPath, err)
			}
			if docNode.Kind != yaml.DocumentNode || len(docNode.Content) == 0 {
				t.Fatalf("%s must be a non-empty YAML document", tc.relPath)
			}
			permNode := findYAMLMapValue(docNode.Content[0], "permissions")
			if permNode == nil || permNode.Kind != yaml.MappingNode || len(permNode.Content) != 0 {
				t.Fatalf("%s must declare top-level permissions: {}", tc.relPath)
			}

			var wf struct {
				Jobs map[string]struct {
					If             string            `yaml:"if"`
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
				t.Fatalf("yaml.Unmarshal(%s) failed: %v", tc.relPath, err)
			}

			if len(wf.Jobs) != len(tc.expectedJobs) {
				t.Fatalf("%s job count = %d, want %d", tc.relPath, len(wf.Jobs), len(tc.expectedJobs))
			}

			var allRuns strings.Builder
			var allUses []string

			for jobName, wantPerms := range tc.expectedJobs {
				job, ok := wf.Jobs[jobName]
				if !ok {
					t.Fatalf("%s missing job %q", tc.relPath, jobName)
				}
				if job.TimeoutMinutes <= 0 {
					t.Errorf("%s job %q must set explicit timeout-minutes > 0", tc.relPath, jobName)
				}
				if len(job.Permissions) != len(wantPerms) {
					t.Errorf("%s job %q permissions = %+v, want %+v", tc.relPath, jobName, job.Permissions, wantPerms)
				}
				for k, v := range wantPerms {
					if job.Permissions[k] != v {
						t.Errorf("%s job %q permission %q = %q, want %q", tc.relPath, jobName, k, job.Permissions[k], v)
					}
				}
				if jobName == "publish-release" && !strings.Contains(job.If, "refs/tags/v") {
					t.Errorf("%s job %q must gate on refs/tags/v, got if=%q", tc.relPath, jobName, job.If)
				}

				for i, step := range job.Steps {
					if step.Uses != "" {
						allUses = append(allUses, step.Uses)
						if !shaPinnedUsesRe.MatchString(step.Uses) {
							t.Errorf("%s job %q step[%d] uses=%q is not pinned to a 40-char commit SHA", tc.relPath, jobName, i, step.Uses)
						}
						if strings.HasPrefix(step.Uses, "actions/checkout@") {
							if pc, ok := step.With["persist-credentials"]; !ok || pc != false {
								t.Errorf("%s job %q step[%d] actions/checkout must set persist-credentials: false", tc.relPath, jobName, i)
							}
						}
						if strings.HasPrefix(step.Uses, "actions/setup-") {
							if cv, ok := step.With["cache"]; !ok || cv != false {
								t.Errorf("%s job %q step[%d] %s must set cache: false", tc.relPath, jobName, i, step.Uses)
							}
						}
					}
					if step.Run != "" {
						allRuns.WriteString(step.Run)
						allRuns.WriteByte('\n')
						for _, bad := range forbiddenRunInterpolations {
							if strings.Contains(step.Run, bad) {
								t.Errorf("%s job %q step[%d] interpolates %q directly in run:", tc.relPath, jobName, i, bad)
							}
						}
					}
				}
			}

			runsText := allRuns.String()
			for _, snip := range tc.requiredRunSnips {
				if !strings.Contains(runsText, snip) {
					t.Errorf("%s missing required run snippet %q", tc.relPath, snip)
				}
			}
			for _, pfx := range tc.requiredUsesPfx {
				found := false
				for _, u := range allUses {
					if strings.HasPrefix(u, pfx) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s missing required action prefix %q", tc.relPath, pfx)
				}
			}

			writeTestFile(t, filepath.Join(tmpRepo, tc.relPath), string(raw))
		})
	}

	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
		R004: rules.R004Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001, R004) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001/R004 findings on ci.yml/release.yml, got %+v", parsed.Findings)
	}
}
