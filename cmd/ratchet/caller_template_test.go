package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/rules"
)

func TestCallerTemplateStructureAndSecurity(t *testing.T) {
	root := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "action", "caller-template.yml"))
	if err != nil {
		t.Fatalf("read action/caller-template.yml: %v", err)
	}

	var docNode yaml.Node
	if err := yaml.Unmarshal(raw, &docNode); err != nil {
		t.Fatalf("yaml.Unmarshal(caller-template.yml) into Node failed: %v", err)
	}
	if docNode.Kind != yaml.DocumentNode || len(docNode.Content) == 0 {
		t.Fatal("caller-template.yml must be a non-empty YAML document")
	}

	topMap := docNode.Content[0]
	if topMap.Kind != yaml.MappingNode {
		t.Fatalf("caller-template.yml root must be a mapping, got kind %v", topMap.Kind)
	}

	permNode := findYAMLMapValue(topMap, "permissions")
	if permNode == nil {
		t.Fatal("caller-template.yml must declare top-level permissions: {}")
	}
	if permNode.Kind != yaml.MappingNode || len(permNode.Content) != 0 {
		t.Fatalf("caller-template.yml top-level permissions must be empty {}, got kind=%v len=%d", permNode.Kind, len(permNode.Content))
	}

	onNode := findYAMLMapValue(topMap, "on")
	if onNode == nil || onNode.Kind != yaml.MappingNode {
		t.Fatal("caller-template.yml must declare on: trigger mapping")
	}

	for _, reqTrigger := range []string{"pull_request", "merge_group", "push"} {
		trigNode := findYAMLMapValue(onNode, reqTrigger)
		if trigNode == nil {
			t.Fatalf("caller-template.yml missing required trigger %q", reqTrigger)
		}
		if findYAMLMapValue(trigNode, "paths") != nil || findYAMLMapValue(trigNode, "paths-ignore") != nil {
			t.Fatalf("caller-template.yml trigger %q must not define path filters (paths/paths-ignore)", reqTrigger)
		}
	}

	var wf struct {
		Name string `yaml:"name"`
		On   struct {
			PullRequest struct {
				Branches []string `yaml:"branches"`
			} `yaml:"pull_request"`
			MergeGroup struct {
				Branches []string `yaml:"branches"`
			} `yaml:"merge_group"`
			Push struct {
				Branches []string `yaml:"branches"`
			} `yaml:"push"`
		} `yaml:"on"`
		Jobs map[string]struct {
			Name           string            `yaml:"name"`
			RunsOn         string            `yaml:"runs-on"`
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
		t.Fatalf("yaml.Unmarshal(caller-template.yml) failed: %v", err)
	}

	if len(wf.Jobs) == 0 {
		t.Fatal("caller-template.yml must define at least one job")
	}

	forbiddenRunInterpolations := []string{
		"${{ github.event.",
		"${{github.event.",
		"${{ inputs.",
		"${{inputs.",
		"${{ github.base_ref",
		"${{github.base_ref",
		"${{ github.head_ref",
		"${{github.head_ref",
	}

	for jobName, job := range wf.Jobs {
		if job.TimeoutMinutes <= 0 {
			t.Errorf("job %q must set explicit timeout-minutes > 0", jobName)
		}
		if job.Permissions["contents"] != "read" {
			t.Errorf("job %q must set permissions.contents: read, got %q", jobName, job.Permissions["contents"])
		}
		for scope, level := range job.Permissions {
			if scope == "contents" {
				continue
			}
			if jobName == "ratchet-gate" && scope == "pull-requests" && level == "write" {
				continue
			}
			t.Errorf("job %q has unexpected permission %s: %s", jobName, scope, level)
		}

		for i, step := range job.Steps {
			if step.Uses != "" {
				if !strings.HasPrefix(step.Uses, "./") && !shaPinnedUsesRe.MatchString(step.Uses) {
					t.Errorf("job %q step[%d] uses=%q is not pinned to a 40-char commit SHA", jobName, i, step.Uses)
				}
				if strings.HasPrefix(step.Uses, "actions/checkout@") {
					pc, ok := step.With["persist-credentials"]
					if !ok || pc != false {
						t.Errorf("job %q step[%d] actions/checkout must set persist-credentials: false", jobName, i)
					}
				}
				if strings.HasPrefix(step.Uses, "actions/setup-") {
					cacheVal, ok := step.With["cache"]
					if !ok || cacheVal != false {
						t.Errorf("job %q step[%d] %s must set cache: false", jobName, i, step.Uses)
					}
				}
			}
			for _, bad := range forbiddenRunInterpolations {
				if strings.Contains(step.Run, bad) {
					t.Errorf("job %q step[%d] interpolates untrusted context %q directly in run:", jobName, i, bad)
				}
			}
		}
	}

	tmpRepo := t.TempDir()
	writeTestFile(t, filepath.Join(tmpRepo, ".github", "workflows", "ratchet.yml"), string(raw))
	parsed, err := rules.Evaluate(tmpRepo, rules.RulePackConfig{
		R001: rules.R001Config{Enabled: true},
	}, ingest.DefaultRegistry())
	if err != nil {
		t.Fatalf("rules.Evaluate(R001) failed: %v", err)
	}
	if len(parsed.Findings) != 0 {
		t.Fatalf("expected 0 R001 findings on caller-template.yml, got %+v", parsed.Findings)
	}
}

func findYAMLMapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func TestPrePushHookValidationAndExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts/pre-push-hook.sh requires POSIX bash (executed via WSL/Linux)")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available on PATH")
	}

	root := findRepoRoot(t)
	hookPath := filepath.Join(root, "scripts", "pre-push-hook.sh")
	validSHA1 := "0123456789abcdef0123456789abcdef01234567"
	zeroSHA := "0000000000000000000000000000000000000000"
	validStdin := fmt.Sprintf("refs/heads/feat/test %s refs/heads/feat/test %s\n", validSHA1, zeroSHA)

	makeStubRatchet := func(t *testing.T, exitCode int, executable bool) string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "ratchet")
		script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" != "check --local --target main" ]]; then
  echo "unexpected args: $*" >&2
  exit 99
fi
exit %d
`, exitCode)
		mode := os.FileMode(0o644)
		if executable {
			mode = 0o755
		}
		if err := os.WriteFile(p, []byte(script), mode); err != nil {
			t.Fatalf("write stub ratchet: %v", err)
		}
		return p
	}

	tests := []struct {
		name           string
		stdin          string
		ratchetBin     func(t *testing.T) string
		targetOverride string
		pathOverride   string
		wantExit       int
		wantStderrSub  string
	}{
		{
			name:          "empty_stdin",
			stdin:         "",
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "empty stdin",
		},
		{
			name:          "whitespace_only_stdin",
			stdin:         "\n\n",
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "empty stdin",
		},
		{
			name:          "malformed_too_few_fields",
			stdin:         fmt.Sprintf("refs/heads/main %s refs/heads/main\n", validSHA1),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed pre-push stdin line",
		},
		{
			name:          "malformed_too_many_fields",
			stdin:         fmt.Sprintf("refs/heads/main %s refs/heads/main %s extra\n", validSHA1, zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed pre-push stdin line",
		},
		{
			name:          "hostile_shell_metachar_semicolon",
			stdin:         fmt.Sprintf("refs/heads/feat;id %s refs/heads/feat %s\n", validSHA1, zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed or unsafe ref name",
		},
		{
			name:          "hostile_shell_metachar_subshell",
			stdin:         fmt.Sprintf("refs/heads/$(whoami) %s refs/heads/feat %s\n", validSHA1, zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed or unsafe ref name",
		},
		{
			name:          "hostile_shell_metachar_backtick",
			stdin:         fmt.Sprintf("refs/heads/`id` %s refs/heads/feat %s\n", validSHA1, zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed or unsafe ref name",
		},
		{
			name:          "hostile_path_traversal",
			stdin:         fmt.Sprintf("refs/heads/../../etc/passwd %s refs/heads/feat %s\n", validSHA1, zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "unsafe ref path traversal",
		},
		{
			name:          "invalid_ref_prefix",
			stdin:         fmt.Sprintf("main %s refs/heads/main %s\n", validSHA1, zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed or unsafe ref name",
		},
		{
			name:          "invalid_sha",
			stdin:         fmt.Sprintf("refs/heads/main deadbeef refs/heads/main %s\n", zeroSHA),
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:      4,
			wantStderrSub: "malformed object SHA",
		},
		{
			name:           "unsafe_target_flag",
			stdin:          validStdin,
			ratchetBin:     func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			targetOverride: "--help",
			wantExit:       4,
			wantStderrSub:  "unsafe RATCHET_TARGET",
		},
		{
			name:          "missing_binary",
			stdin:         validStdin,
			ratchetBin:    func(t *testing.T) string { return filepath.Join(t.TempDir(), "does-not-exist") },
			wantExit:      4,
			wantStderrSub: "missing or not executable",
		},
		{
			name:          "non_executable_binary",
			stdin:         validStdin,
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, false) },
			wantExit:      4,
			wantStderrSub: "missing or not executable",
		},
		{
			name:          "missing_git",
			stdin:         validStdin,
			ratchetBin:    func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			pathOverride:  t.TempDir(),
			wantExit:      4,
			wantStderrSub: "git executable not found",
		},
		{
			name:       "propagate_exit_0",
			stdin:      validStdin,
			ratchetBin: func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:   0,
		},
		{
			name:       "propagate_exit_1",
			stdin:      validStdin,
			ratchetBin: func(t *testing.T) string { return makeStubRatchet(t, 1, true) },
			wantExit:   1,
		},
		{
			name:       "propagate_exit_2",
			stdin:      validStdin,
			ratchetBin: func(t *testing.T) string { return makeStubRatchet(t, 2, true) },
			wantExit:   2,
		},
		{
			name:       "propagate_exit_3",
			stdin:      validStdin,
			ratchetBin: func(t *testing.T) string { return makeStubRatchet(t, 3, true) },
			wantExit:   3,
		},
		{
			name:       "valid_delete_ref",
			stdin:      fmt.Sprintf("(delete) %s refs/heads/old %s\n", zeroSHA, validSHA1),
			ratchetBin: func(t *testing.T) string { return makeStubRatchet(t, 0, true) },
			wantExit:   0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bin := tc.ratchetBin(t)
			cmd := exec.Command(bashPath, hookPath, "origin", "https://example.invalid/repo.git")
			cmd.Dir = root
			cmd.Stdin = strings.NewReader(tc.stdin)

			var stderr bytes.Buffer
			cmd.Stderr = &stderr

			env := []string{
				"RATCHET_BIN=" + bin,
			}
			if tc.targetOverride != "" {
				env = append(env, "RATCHET_TARGET="+tc.targetOverride)
			}
			if tc.pathOverride != "" {
				env = append(env, "PATH="+tc.pathOverride)
			} else {
				env = append(env, "PATH="+os.Getenv("PATH"))
			}
			cmd.Env = env

			err := cmd.Run()
			gotExit := 0
			if err != nil {
				if exitErr, ok := err.(*exec.ExitError); ok {
					gotExit = exitErr.ExitCode()
				} else {
					t.Fatalf("exec error: %v", err)
				}
			}

			if gotExit != tc.wantExit {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", gotExit, tc.wantExit, stderr.String())
			}
			if tc.wantStderrSub != "" && !strings.Contains(stderr.String(), tc.wantStderrSub) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderrSub)
			}
		})
	}
}
