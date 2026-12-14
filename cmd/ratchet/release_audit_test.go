package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/policy"
	"github.com/Kesab2909/ratchet/internal/rules"
)

func TestReleaseDocsAndWorkflowsAudit(t *testing.T) {
	root := findRepoRoot(t)

	requiredDocs := []string{
		"README.md",
		"docs/policy-and-waivers.md",
		"docs/threat-model-and-invariants.md",
		".github/workflows/ci.yml",
		".github/workflows/release.yml",
		".github/workflows/ratchet-gate.yml",
		".github/CODEOWNERS",
		".ratchet.yml",
		".github/ratchet/baseline.json",
		".github/ratchet/waivers.yml",
	}

	for _, rel := range requiredDocs {
		full := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Stat(full)
		if err != nil {
			t.Fatalf("required release file %q missing: %v", rel, err)
		}
		if info.Size() == 0 {
			t.Fatalf("required release file %q is empty", rel)
		}
	}

	tmpRepo := t.TempDir()
	for _, wfName := range []string{"ci.yml", "release.yml", "ratchet-gate.yml"} {
		src := filepath.Join(root, ".github", "workflows", wfName)
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}

		var wf struct {
			Jobs map[string]struct {
				Steps []struct {
					Uses string `yaml:"uses"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("yaml.Unmarshal(%s) failed: %v", wfName, err)
		}
		for jobName, job := range wf.Jobs {
			for i, step := range job.Steps {
				if step.Uses != "" && !strings.HasPrefix(step.Uses, "./") && !shaPinnedUsesRe.MatchString(step.Uses) {
					t.Fatalf(".github/workflows/%s job %q step[%d] uses=%q is not pinned to a 40-char commit SHA", wfName, jobName, i, step.Uses)
				}
			}
		}

		writeTestFile(t, filepath.Join(tmpRepo, ".github", "workflows", wfName), string(raw))
	}

	if _, err := policy.ReadPolicyFile(filepath.Join(root, ".ratchet.yml")); err != nil {
		t.Fatalf("ReadPolicyFile(.ratchet.yml) failed: %v", err)
	}
	if _, err := baseline.ReadBaselineFile(filepath.Join(root, ".github", "ratchet", "baseline.json"), 0); err != nil {
		t.Fatalf("ReadBaselineFile(.github/ratchet/baseline.json) failed: %v", err)
	}
	if _, err := policy.ReadWaiversFile(filepath.Join(root, ".github", "ratchet", "waivers.yml"), time.Now().UTC()); err != nil {
		t.Fatalf("ReadWaiversFile(.github/ratchet/waivers.yml) failed: %v", err)
	}

	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001 findings on self-hosted workflows, got %+v", parsed.Findings)
	}
}

func TestGoModOnlyYamlV3Dependency(t *testing.T) {
	root := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	inRequire := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if trimmed == "require (" {
			inRequire = true
			continue
		}
		if trimmed == ")" && inRequire {
			inRequire = false
			continue
		}
		if strings.HasPrefix(trimmed, "require ") || inRequire {
			dep := strings.Fields(strings.TrimPrefix(trimmed, "require "))[0]
			if dep != "gopkg.in/yaml.v3" && !strings.HasPrefix(dep, "github.com/aws/") {
				t.Fatalf("unexpected external dependency in go.mod: %q", dep)
			}
		}
	}
}
