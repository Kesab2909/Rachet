package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDesignDocCompletenessAndPathIntegrity(t *testing.T) {
	root := findRepoRoot(t)
	designPath := filepath.Join(root, "docs", "DESIGN.md")

	raw, err := os.ReadFile(designPath)
	if err != nil {
		t.Fatalf("read docs/DESIGN.md: %v", err)
	}
	content := string(raw)
	if strings.TrimSpace(content) == "" {
		t.Fatal("docs/DESIGN.md must not be empty")
	}

	placeholderRe := regexp.MustCompile(`(?i)\b(TODO|TBD|FIXME)\b`)
	if match := placeholderRe.FindString(content); match != "" {
		t.Fatalf("docs/DESIGN.md contains forbidden placeholder %q", match)
	}

	requiredTerms := []struct {
		name string
		term string
	}{
		{"set_B_merge_base", `B_{\text{merge\_base}}`},
		{"set_B_PR", `B_{\text{PR}}`},
		{"set_R_curr", `R_{\text{curr}}`},
		{"set_R_new", `R_{\text{new}}`},
		{"set_D_resolved", `D_{\text{resolved}}`},
		{"set_D_remaining", `D_{\text{remaining}}`},
		{"pass_1", "Pass 1"},
		{"pass_2", "Pass 2"},
		{"pass_3", "Pass 3"},
		{"class_legacy", "ClassLegacy"},
		{"class_legacy_modified", "ClassLegacyModified"},
		{"class_new", "ClassNew"},
		{"severity_escalation", "EscalatedOver"},
		{"scope_changed", "scope: changed"},
		{"scope_full", "scope: full"},
		{"cross_file_ripple", "Cross-File Ripple"},
		{"non_circular_release", "Non-Circular Release"},
		{"sha256sums", "SHA256SUMS"},
		{"provenance_attestation", "attest-build-provenance"},
		{"exit_pass", "ExitPass"},
		{"exit_regressions", "ExitRegressions"},
		{"exit_integrity", "ExitIntegrityFail"},
		{"exit_scanner", "ExitScannerError"},
		{"exit_config", "ExitConfigError"},
		{"exit_internal", "ExitInternalError"},
		{"integrity_hash", "integrity_hash"},
		{"decision_hash", "decision_hash"},
		{"compute_integrity_hash", "ComputeIntegrityHash"},
		{"compute_decision_hash", "ComputeDecisionHash"},
		{"aws_r001_live", "R001-LIVE"},
		{"aws_iam_get_role", "iam:GetRole"},
		{"aws_s3_put_object", "s3:PutObject"},
		{"aws_upload_receipt", "UploadReceipt"},
	}

	for _, tc := range requiredTerms {
		t.Run("term_"+tc.name, func(t *testing.T) {
			if !strings.Contains(content, tc.term) {
				t.Fatalf("docs/DESIGN.md missing required technical term/section %q", tc.term)
			}
		})
	}

	// Verify every backticked repository file or directory path referenced in docs/DESIGN.md exists.
	pathRefRe := regexp.MustCompile("`((?:\\.github|action|cmd|internal|docs|proof)/[A-Za-z0-9_./-]+|Makefile|\\.ratchet\\.yml)`")
	matches := pathRefRe.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		t.Fatal("expected docs/DESIGN.md to reference repository paths")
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
				t.Fatalf("docs/DESIGN.md references missing repo path %q: %v", rel, err)
			}
		})
	}
}
