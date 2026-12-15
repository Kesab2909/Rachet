package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/policy"
)

type fixtureManifest struct {
	SchemaVersion string `json:"schema_version"`
	Stages        []struct {
		ID                    string `json:"id"`
		Name                  string `json:"name"`
		EventFixture          string `json:"event_fixture"`
		SecondaryEventFixture string `json:"secondary_event_fixture"`
		PolicyFixture         string `json:"policy_fixture"`
		SpoofedPolicyFixture  string `json:"spoofed_policy_fixture"`
		SARIFuture            string `json:"sarif_fixture"`
		PatchFixture          string `json:"patch_fixture"`
		StateFixture          string `json:"state_fixture"`
		MigrationMapFixture   string `json:"migration_map_fixture"`
		WaiversActiveFixture  string `json:"waivers_active_fixture"`
		WaiversExpiredFixture string `json:"waivers_expired_fixture"`
		ExpectedExitCode      int    `json:"expected_exit_code"`
	} `json:"stages"`
}

func TestLabFixturesManifestAndContracts(t *testing.T) {
	root := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "manifest.json"))
	if err != nil {
		t.Fatalf("read lab/fixtures/manifest.json: %v", err)
	}

	var mf fixtureManifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatalf("unmarshal lab/fixtures/manifest.json: %v", err)
	}
	if len(mf.Stages) != 19 {
		t.Fatalf("manifest stage count = %d, want 19 (S1..S19)", len(mf.Stages))
	}

	seenIDs := make(map[string]struct{}, len(mf.Stages))
	for i, st := range mf.Stages {
		wantID := fmt.Sprintf("S%d", i+1)
		if st.ID != wantID {
			t.Fatalf("stage[%d].id = %q, want %q", i, st.ID, wantID)
		}
		if _, dup := seenIDs[st.ID]; dup {
			t.Fatalf("duplicate stage id %q", st.ID)
		}
		seenIDs[st.ID] = struct{}{}

		t.Run(st.ID, func(t *testing.T) {
			for _, rel := range []string{
				st.EventFixture,
				st.SecondaryEventFixture,
				st.PolicyFixture,
				st.SpoofedPolicyFixture,
				st.SARIFuture,
				st.PatchFixture,
				st.StateFixture,
				st.MigrationMapFixture,
				st.WaiversActiveFixture,
				st.WaiversExpiredFixture,
			} {
				if rel == "" {
					continue
				}
				full := filepath.Join(root, filepath.FromSlash(rel))
				info, err := os.Stat(full)
				if err != nil {
					t.Fatalf("missing fixture %q: %v", rel, err)
				}
				if info.Size() == 0 {
					t.Fatalf("empty fixture %q", rel)
				}
			}

			if st.PolicyFixture != "" {
				if _, err := policy.ReadPolicyFile(filepath.Join(root, filepath.FromSlash(st.PolicyFixture))); err != nil {
					t.Fatalf("ReadPolicyFile(%s): %v", st.PolicyFixture, err)
				}
			}
			if st.SpoofedPolicyFixture != "" {
				if _, err := policy.ReadPolicyFile(filepath.Join(root, filepath.FromSlash(st.SpoofedPolicyFixture))); err != nil {
					t.Fatalf("ReadPolicyFile(%s): %v", st.SpoofedPolicyFixture, err)
				}
			}
			if st.MigrationMapFixture != "" {
				mmRaw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(st.MigrationMapFixture)))
				if err != nil {
					t.Fatalf("read %s: %v", st.MigrationMapFixture, err)
				}
				if _, err := baseline.ParseAndVerifyMigrationMap(mmRaw, 0); err != nil {
					t.Fatalf("ParseAndVerifyMigrationMap(%s): %v", st.MigrationMapFixture, err)
				}
			}
			if st.SARIFuture != "" {
				parsed, err := ingest.ParseSARIFFile(filepath.Join(root, filepath.FromSlash(st.SARIFuture)), ingest.DefaultParseOptions("", ingest.DefaultLimits()))
				if err != nil {
					t.Fatalf("ParseSARIFFile(%s): %v", st.SARIFuture, err)
				}
				if len(parsed.Findings) == 0 {
					t.Fatalf("ParseSARIFFile(%s) returned 0 findings", st.SARIFuture)
				}
				for _, f := range parsed.Findings {
					if strings.HasPrefix(f.Anchor, "ordinal:") {
						t.Fatalf("SARIF %s finding %q fell back to ordinal anchor", st.SARIFuture, f.PrimaryKey)
					}
				}
			}
		})
	}
}

func TestLabWebhookEventsPoliciesAndFailClosedFixtures(t *testing.T) {
	root := findRepoRoot(t)

	type prEvent struct {
		Action      string `json:"action"`
		Number      int    `json:"number"`
		PullRequest struct {
			User struct {
				Login string `json:"login"`
			} `json:"user"`
			Base struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"base"`
			Head struct {
				Repo struct {
					FullName string `json:"full_name"`
					Fork     bool   `json:"fork"`
				} `json:"repo"`
			} `json:"head"`
		} `json:"pull_request"`
	}

	t.Run("webhook_pull_request_internal", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "events", "pull_request.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ev prEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.PullRequest.Head.Repo.Fork || ev.PullRequest.Head.Repo.FullName != ev.PullRequest.Base.Repo.FullName {
			t.Fatalf("expected internal same-repo PR, got %+v", ev)
		}
	})

	t.Run("webhook_pull_request_fork", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "events", "pull_request_fork.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ev prEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		if !ev.PullRequest.Head.Repo.Fork || ev.PullRequest.Head.Repo.FullName == ev.PullRequest.Base.Repo.FullName {
			t.Fatalf("expected fork PR, got %+v", ev)
		}
	})

	t.Run("webhook_pull_request_dependabot", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "events", "pull_request_dependabot.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ev prEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.PullRequest.User.Login != "dependabot[bot]" {
			t.Fatalf("login = %q, want dependabot[bot]", ev.PullRequest.User.Login)
		}
	})

	t.Run("webhook_merge_group", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "events", "merge_group.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Action     string `json:"action"`
			MergeGroup struct {
				BaseSHA string `json:"base_sha"`
				HeadSHA string `json:"head_sha"`
			} `json:"merge_group"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Action != "checks_requested" || ev.MergeGroup.BaseSHA == "" || ev.MergeGroup.HeadSHA == "" {
			t.Fatalf("unexpected merge_group event: %+v", ev)
		}
	})

	t.Run("webhook_push", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "events", "push.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Ref    string `json:"ref"`
			Before string `json:"before"`
			After  string `json:"after"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Ref != "refs/heads/main" || ev.Before == "" || ev.After == "" {
			t.Fatalf("unexpected push event: %+v", ev)
		}
	})

	t.Run("waivers_active_and_expired", func(t *testing.T) {
		now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
		activeRaw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "policies", "waivers-active.yml"))
		if err != nil {
			t.Fatal(err)
		}
		wfActive, err := policy.ParseWaivers(activeRaw, now)
		if err != nil || len(wfActive.Waivers) != 1 {
			t.Fatalf("ParseWaivers(active) err=%v wf=%+v", err, wfActive)
		}

		expiredRaw, err := os.ReadFile(filepath.Join(root, "lab", "fixtures", "policies", "waivers-expired.yml"))
		if err != nil {
			t.Fatal(err)
		}
		wfExpired, err := policy.ParseWaivers(expiredRaw, now)
		if err != nil || len(wfExpired.Waivers) != 1 {
			t.Fatalf("ParseWaivers(expired) err=%v wf=%+v", err, wfExpired)
		}
	})

	t.Run("adversarial_injection_sanitized", func(t *testing.T) {
		parsed, err := ingest.ParseSARIFFile(
			filepath.Join(root, "lab", "fixtures", "sarif", "adversarial-injection.sarif"),
			ingest.DefaultParseOptions("", ingest.DefaultLimits()),
		)
		if err != nil || len(parsed.Findings) != 1 {
			t.Fatalf("ParseSARIFFile(adversarial) err=%v count=%d", err, len(parsed.Findings))
		}
		msg := parsed.Findings[0].Message
		sanitizedMD := emit.SanitizeMarkdownText(msg)
		if strings.Contains(sanitizedMD, "<script>") || strings.Contains(sanitizedMD, "\u202e") || strings.Contains(sanitizedMD, "@admin") {
			t.Fatalf("SanitizeMarkdownText leaked unsafe content: %q", sanitizedMD)
		}
	})

	t.Run("tampered_baseline_rejected_fail_closed", func(t *testing.T) {
		tamperedPath := filepath.Join(root, "lab", "fixtures", "patches", "s05-baseline-tamper.json")
		if _, err := baseline.ReadBaselineFile(tamperedPath, 0); err == nil {
			t.Fatal("expected ReadBaselineFile to reject tampered baseline fixture")
		}
	})

	t.Run("hostile_path_traversal_sarif_rejected", func(t *testing.T) {
		tmp := filepath.Join(t.TempDir(), "hostile.sarif")
		hostile := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"results":[{"ruleId":"r1","level":"error","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../../etc/passwd"},"region":{"startLine":1}}}]}]}]}`
		if err := os.WriteFile(tmp, []byte(hostile), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ingest.ParseSARIFFile(tmp, ingest.ParseOptions{Limits: ingest.DefaultLimits()}); err == nil {
			t.Fatal("expected ParseSARIFFile to reject path traversal URI")
		}
	})
}
