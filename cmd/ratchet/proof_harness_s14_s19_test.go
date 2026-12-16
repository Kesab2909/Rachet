package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/match"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

func TestProofHarnessS14ToS19AndInvariants(t *testing.T) {
	root := findRepoRoot(t)
	proofPath := filepath.Join(root, "proof", "run_proof.sh")

	raw, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read proof/run_proof.sh: %v", err)
	}
	content := string(raw)

	if strings.Contains(content, "\r\n") {
		t.Fatal("proof/run_proof.sh must use LF line endings, found CRLF")
	}
	if !strings.Contains(content, "set -euo pipefail") {
		t.Fatal("proof/run_proof.sh must enforce set -euo pipefail")
	}

	for i := 1; i <= 19; i++ {
		stageMarker := fmt.Sprintf("pass_stage L%02d", i)
		if !strings.Contains(content, stageMarker) {
			t.Fatalf("proof/run_proof.sh missing required lab stage %q", stageMarker)
		}
	}

	if runtime.GOOS != "windows" {
		if bashPath, err := exec.LookPath("bash"); err == nil {
			cmd := exec.Command(bashPath, "-n", proofPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("bash -n proof/run_proof.sh failed: %v\n%s", err, string(out))
			}
		}
	}

	t.Run("suppression_diff_audit_blocks_ignore_addition", func(t *testing.T) {
		diff := "+++ b/.trivyignore\n@@ -0,0 +1,1 @@\n+CVE-2022-41723\n"
		res, err := policy.AuditUnifiedDiff([]byte(diff), policy.SuppressionsPolicy{
			Mode:   model.ModeEnforce,
			MaxNew: 0,
		})
		if err != nil {
			t.Fatalf("AuditUnifiedDiff failed: %v", err)
		}
		if !res.Blocking || res.NewCount < 1 {
			t.Fatalf("expected blocking suppression audit result, got %+v", res)
		}
	})

	t.Run("adversarial_injection_sarif_sanitization", func(t *testing.T) {
		parsed, err := ingest.ParseSARIFFile(
			filepath.Join(root, "lab", "fixtures", "sarif", "adversarial-injection.sarif"),
			ingest.DefaultParseOptions("", ingest.DefaultLimits()),
		)
		if err != nil || len(parsed.Findings) != 1 {
			t.Fatalf("ParseSARIFFile(adversarial) err=%v count=%d", err, len(parsed.Findings))
		}
		msg := parsed.Findings[0].Message
		escapedCmd := emit.EscapeWorkflowCommandData(msg)
		if strings.Contains(escapedCmd, "\n") || strings.Contains(escapedCmd, "\r") {
			t.Fatalf("EscapeWorkflowCommandData retained raw newline: %q", escapedCmd)
		}
		sanitizedMD := emit.SanitizeMarkdownText(msg)
		if strings.Contains(sanitizedMD, "<script>") || strings.Contains(sanitizedMD, "@admin") || strings.Contains(sanitizedMD, "\u202e") {
			t.Fatalf("SanitizeMarkdownText retained unsafe content: %q", sanitizedMD)
		}
	})

	t.Run("multiplicity_surplus_catches_count_increase", func(t *testing.T) {
		bf, err := baseline.ReadBaselineFile(
			filepath.Join(root, "lab", "repos", "brownfield-platform", ".github", "ratchet", "baseline.json"),
			0,
		)
		if err != nil {
			t.Fatalf("ReadBaselineFile: %v", err)
		}
		parsed, err := ingest.ParseSARIFFile(
			filepath.Join(root, "lab", "fixtures", "sarif", "multiplicity-surplus.sarif"),
			ingest.DefaultParseOptions("", ingest.DefaultLimits()),
		)
		if err != nil {
			t.Fatalf("ParseSARIFFile(multiplicity-surplus): %v", err)
		}
		res, err := match.MatchAll(parsed.Findings, match.RemappedFromEntries(bf.Entries))
		if err != nil {
			t.Fatalf("MatchAll: %v", err)
		}
		if res.LegacyCount != 1 || res.NewCount != 1 {
			t.Fatalf("expected LegacyCount=1 NewCount=1 for multiplicity surplus, got Legacy=%d New=%d", res.LegacyCount, res.NewCount)
		}
	})
}
