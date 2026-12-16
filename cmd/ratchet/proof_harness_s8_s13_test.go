package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/policy"
)

func TestProofHarnessS8ToS13AndFailClosedFixtures(t *testing.T) {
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

	for _, stage := range []string{
		"pass_stage L08",
		"pass_stage L09",
		"pass_stage L10",
		"pass_stage L11",
		"pass_stage L12",
		"pass_stage L13",
	} {
		if !strings.Contains(content, stage) {
			t.Fatalf("proof/run_proof.sh missing required stage %q", stage)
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

	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	waiverRaw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "policies", "waivers-expired.yml"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("mutated_waiver_exceeds_90_days_fails_closed", func(t *testing.T) {
		mutated := strings.Replace(string(waiverRaw), `expires_on: "2026-10-01"`, `expires_on: "2099-01-01"`, 1)
		if _, err := policy.ParseWaivers([]byte(mutated), now); err == nil {
			t.Fatal("expected ParseWaivers to reject > 90-day waiver")
		}
	})

	t.Run("mutated_policy_invalid_mode_fails_closed", func(t *testing.T) {
		polRaw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "policies", "spoofed-downgrade.yml"))
		if err != nil {
			t.Fatal(err)
		}
		mutated := strings.Replace(string(polRaw), "default_mode: shadow", "default_mode: bogus", 1)
		if _, err := policy.ParsePolicy([]byte(mutated)); err == nil {
			t.Fatal("expected ParsePolicy to reject invalid default_mode")
		}
	})

	t.Run("corrupted_sarif_fails_closed", func(t *testing.T) {
		badPath := filepath.Join(t.TempDir(), "bad.sarif")
		if err := os.WriteFile(badPath, []byte("{corrupted"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ingest.ParseSARIFFile(badPath, ingest.DefaultParseOptions("", ingest.DefaultLimits())); err == nil {
			t.Fatal("expected ParseSARIFFile to reject corrupted JSON")
		}
	})

	t.Run("fork_and_dependabot_comment_skip_guard", func(t *testing.T) {
		skip, reason := emit.ShouldSkipPRComment(emit.PRCommentContext{
			Token:    "tok",
			PRNumber: 102,
			IsFork:   true,
			PRAuthor: "external-contributor",
		})
		if !skip || reason == "" {
			t.Fatalf("expected fork PR to skip comment, got skip=%v reason=%q", skip, reason)
		}

		skipBot, reasonBot := emit.ShouldSkipPRComment(emit.PRCommentContext{
			Token:    "tok",
			PRNumber: 103,
			IsFork:   false,
			PRAuthor: "dependabot[bot]",
		})
		if !skipBot || reasonBot == "" {
			t.Fatalf("expected dependabot PR to skip comment, got skip=%v reason=%q", skipBot, reasonBot)
		}
	})
}
