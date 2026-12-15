package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestREADMECompletenessAndHonestyGuardrails(t *testing.T) {
	root := findRepoRoot(t)
	readmePath := filepath.Join(root, "README.md")

	raw, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	content := string(raw)
	if strings.TrimSpace(content) == "" {
		t.Fatal("README.md must not be empty")
	}

	placeholderRe := regexp.MustCompile(`(?i)\b(TODO|TBD|FIXME)\b`)
	if match := placeholderRe.FindString(content); match != "" {
		t.Fatalf("README.md contains forbidden placeholder %q", match)
	}

	requiredTerms := []struct {
		name string
		term string
	}{
		{"guardrail_not_scanner_replacement", "Not a Scanner Replacement"},
		{"guardrail_runtime_containment", "CellBlock"},
		{"guardrail_rename_90", "--find-renames=90%"},
		{"guardrail_pass2", "Pass 2"},
		{"guardrail_scope_changed", "scope: changed"},
		{"guardrail_scope_full", "scope: full"},
		{"guardrail_soc2_non_cert", "does **not** constitute SOC 2 or regulatory compliance certification"},
		{"architecture_diagram", "```text"},
		{"quickstart_init", "ratchet baseline init"},
		{"quickstart_check", "ratchet check --local --target main"},
		{"cmd_tighten", "ratchet tighten"},
		{"cmd_rebase", "ratchet rebase"},
		{"cmd_drift", "ratchet drift"},
		{"cmd_rollout", "ratchet rollout"},
		{"cmd_evidence", "ratchet evidence"},
		{"cmd_doctor", "ratchet doctor"},
		{"comparison_matrix", "Honest Comparison Matrix"},
		{"tier_oss", "Apache-2.0"},
		{"tier_commercial_pilot", "Commercial Pilot"},
		{"tier_managed_evidence", "Managed Audit-Evidence"},
	}

	for _, tc := range requiredTerms {
		t.Run("term_"+tc.name, func(t *testing.T) {
			if !strings.Contains(content, tc.term) {
				t.Fatalf("README.md missing required section/guardrail %q", tc.term)
			}
		})
	}

	pathRefRe := regexp.MustCompile("`((?:\\.github|action|cmd|internal|docs|proof|scripts|templates|deploy)/[A-Za-z0-9_./-]+|Makefile|\\.ratchet\\.yml|LICENSE)`")
	matches := pathRefRe.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		t.Fatal("expected README.md to reference repository paths")
	}

	seen := make(map[string]struct{})
	for _, m := range matches {
		rel := strings.TrimSuffix(m[1], "/")
		if _, ok := seen[rel]; ok {
			continue
		}
		seen[rel] = struct{}{}
		t.Run("path_"+rel, func(t *testing.T) {
			full := filepath.Join(root, filepath.FromSlash(rel))
			if _, err := os.Stat(full); err != nil {
				t.Fatalf("README.md references missing repo path %q: %v", rel, err)
			}
		})
	}
}
