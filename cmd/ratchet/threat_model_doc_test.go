package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestThreatModelDocCompletenessAndIntegrity(t *testing.T) {
	root := findRepoRoot(t)
	docPath := filepath.Join(root, "docs", "THREAT_MODEL.md")

	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read docs/THREAT_MODEL.md: %v", err)
	}
	content := string(raw)
	if strings.TrimSpace(content) == "" {
		t.Fatal("docs/THREAT_MODEL.md must not be empty")
	}

	placeholderRe := regexp.MustCompile(`(?i)\b(TODO|TBD|FIXME)\b`)
	if match := placeholderRe.FindString(content); match != "" {
		t.Fatalf("docs/THREAT_MODEL.md contains forbidden placeholder %q", match)
	}

	threatRowRe := regexp.MustCompile(`(?m)^\|\s*\*\*T([0-9]+)\*\*\s*\|`)
	threatMatches := threatRowRe.FindAllStringSubmatch(content, -1)
	seenThreats := make(map[string]struct{}, len(threatMatches))
	for _, m := range threatMatches {
		seenThreats[m[1]] = struct{}{}
	}
	if len(seenThreats) < 10 {
		t.Fatalf("docs/THREAT_MODEL.md must contain at least 10 distinct threat rows (T1..T10), found %d", len(seenThreats))
	}

	requiredTerms := []struct {
		name string
		term string
	}{
		{"trust_boundaries", "Trust Boundaries"},
		{"pass2_substitution_limit", "Pass 2 Substitution Limit"},
		{"unmapped_rename_behavior", "Unmapped Rename Behavior"},
		{"find_renames_90", "--find-renames=90%"},
		{"explicit_non_goals", "Explicit Non-Goals"},
		{"cellblock_boundary", "CellBlock"},
		{"integrity_hash", "integrity_hash"},
		{"io_limit_reader", "io.LimitReader"},
		{"max_string_len", "MaxStringLen"},
		{"default_max_waiver_lifetime", "DefaultMaxWaiverLifetimeDays"},
		{"sha256sums", "SHA256SUMS"},
		{"attest_build_provenance", "actions/attest-build-provenance"},
		{"iam_get_role", "iam:GetRole"},
		{"s3_put_object", "s3:PutObject"},
	}

	for _, tc := range requiredTerms {
		t.Run("term_"+tc.name, func(t *testing.T) {
			if !strings.Contains(content, tc.term) {
				t.Fatalf("docs/THREAT_MODEL.md missing required section/term %q", tc.term)
			}
		})
	}

	pathRefRe := regexp.MustCompile("`((?:\\.github|action|cmd|internal|docs|proof)/[A-Za-z0-9_./-]+|Makefile|\\.ratchet\\.yml)`")
	matches := pathRefRe.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		t.Fatal("expected docs/THREAT_MODEL.md to reference repository paths")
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
				t.Fatalf("docs/THREAT_MODEL.md references missing repo path %q: %v", rel, err)
			}
		})
	}
}
