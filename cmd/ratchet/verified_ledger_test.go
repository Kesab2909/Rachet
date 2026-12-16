package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestVerifiedLedgerCompletenessAndIntegrity(t *testing.T) {
	root := findRepoRoot(t)
	ledgerPath := filepath.Join(root, "VERIFIED.md")

	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("read VERIFIED.md: %v", err)
	}
	content := string(raw)
	if strings.TrimSpace(content) == "" {
		t.Fatal("VERIFIED.md must not be empty")
	}

	placeholderRe := regexp.MustCompile(`(?i)\b(TODO|TBD|FIXME)\b`)
	if match := placeholderRe.FindString(content); match != "" {
		t.Fatalf("VERIFIED.md contains forbidden placeholder %q", match)
	}

	for i := 1; i <= 18; i++ {
		id := fmt.Sprintf("| `S%02d` |", i)
		if !strings.Contains(content, id) {
			t.Fatalf("VERIFIED.md missing core proof stage row %s", id)
		}
	}
	for i := 1; i <= 19; i++ {
		id := fmt.Sprintf("| `L%02d` |", i)
		if !strings.Contains(content, id) {
			t.Fatalf("VERIFIED.md missing lab proof stage row %s", id)
		}
	}

	requiredTerms := []struct {
		name string
		term string
	}{
		{"bench_min_ms", "`min_ms`"},
		{"bench_median_ms", "`median_ms`"},
		{"bench_p95_ms", "`p95_ms`"},
		{"bench_max_ms", "`max_ms`"},
		{"bench_upstream", "upstream_scanner_ms"},
		{"bench_ratchet_check", "ratchet_check_ms"},
		{"bench_total", "total_ms"},
		{"static_go_test_race", "go test -race"},
		{"static_go_vet", "go vet"},
		{"static_zizmor", "zizmor"},
		{"static_sha256sums", "SHA256SUMS"},
		{"static_doctor", "ratchet doctor"},
		{"ci_run_url", "https://github.com/Kesab2909/ratchet/actions/runs/"},
		{"cloud_disclosure", "RATCHET_EVIDENCE_BUCKET"},
	}

	for _, tc := range requiredTerms {
		t.Run("term_"+tc.name, func(t *testing.T) {
			if !strings.Contains(content, tc.term) {
				t.Fatalf("VERIFIED.md missing required verification evidence %q", tc.term)
			}
		})
	}

	pathRefRe := regexp.MustCompile("`((?:\\.github|action|cmd|internal|docs|proof|lab)/[A-Za-z0-9_./-]+|Makefile|\\.ratchet\\.yml)`")
	matches := pathRefRe.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		t.Fatal("expected VERIFIED.md to reference repository paths")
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
				t.Fatalf("VERIFIED.md references missing repo path %q: %v", rel, err)
			}
		})
	}
}
