package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDeploymentDocCompletenessAndIntegrity(t *testing.T) {
	root := findRepoRoot(t)
	docPath := filepath.Join(root, "docs", "DEPLOYMENT.md")

	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read docs/DEPLOYMENT.md: %v", err)
	}
	content := string(raw)
	if strings.TrimSpace(content) == "" {
		t.Fatal("docs/DEPLOYMENT.md must not be empty")
	}

	placeholderRe := regexp.MustCompile(`(?i)\b(TODO|TBD|FIXME)\b`)
	if match := placeholderRe.FindString(content); match != "" {
		t.Fatalf("docs/DEPLOYMENT.md contains forbidden placeholder %q", match)
	}

	requiredTerms := []struct {
		name string
		term string
	}{
		{"baseline_init", "ratchet baseline init"},
		{"ratchet_initialized", "RATCHET_INITIALIZED"},
		{"codeowners", "CODEOWNERS"},
		{"rulesets", "Rulesets"},
		{"require_code_owners", "Require review from Code Owners"},
		{"actions_pr_perms", "Allow GitHub Actions to create and approve pull requests"},
		{"ratchet_drift", "ratchet drift"},
		{"ratchet_rollout", "ratchet rollout --org"},
		{"pat_contents", "Contents"},
		{"pat_pull_requests", "Pull requests"},
		{"pat_issues", "Issues"},
		{"pat_metadata", "Metadata"},
		{"aws_region", "AWS_REGION"},
		{"evidence_bucket", "RATCHET_EVIDENCE_BUCKET"},
		{"verify_oidc_roles", "verify_oidc_roles"},
		{"shadow_mode", "`shadow`"},
		{"warn_mode", "`warn`"},
		{"enforce_mode", "`enforce`"},
		{"enforce_from", "enforce_from"},
		{"ratchet_tighten", "ratchet tighten"},
		{"ratchet_rebase", "ratchet rebase"},
		{"ratchet_migrate", "ratchet migrate"},
	}

	for _, tc := range requiredTerms {
		t.Run("term_"+tc.name, func(t *testing.T) {
			if !strings.Contains(content, tc.term) {
				t.Fatalf("docs/DEPLOYMENT.md missing required section/term %q", tc.term)
			}
		})
	}

	pathRefRe := regexp.MustCompile("`((?:\\.github|action|cmd|internal|docs|proof|scripts|templates|deploy)/[A-Za-z0-9_./-]+|Makefile|\\.ratchet\\.yml)`")
	matches := pathRefRe.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		t.Fatal("expected docs/DEPLOYMENT.md to reference repository paths")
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
				t.Fatalf("docs/DEPLOYMENT.md references missing repo path %q: %v", rel, err)
			}
		})
	}
}
