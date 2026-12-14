package emit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestShouldSkipPRCommentAndZeroHTTPRequests(t *testing.T) {
	var requestCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	tests := []struct {
		name string
		cfg  PRCommentContext
	}{
		{
			name: "fork_PR",
			cfg: PRCommentContext{
				APIBaseURL: srv.URL,
				RepoOwner:  "Kesab2909",
				RepoName:   "ratchet-lab",
				PRNumber:   42,
				Token:      "ghp_testtoken",
				IsFork:     true,
			},
		},
		{
			name: "dependabot_PR_author",
			cfg: PRCommentContext{
				APIBaseURL: srv.URL,
				RepoOwner:  "Kesab2909",
				RepoName:   "ratchet-lab",
				PRNumber:   42,
				Token:      "ghp_testtoken",
				PRAuthor:   "dependabot[bot]",
			},
		},
		{
			name: "dependabot_actor",
			cfg: PRCommentContext{
				APIBaseURL: srv.URL,
				RepoOwner:  "Kesab2909",
				RepoName:   "ratchet-lab",
				PRNumber:   42,
				Token:      "ghp_testtoken",
				Actor:      "Dependabot[bot]",
			},
		},
		{
			name: "renovate_actor",
			cfg: PRCommentContext{
				APIBaseURL: srv.URL,
				RepoOwner:  "Kesab2909",
				RepoName:   "ratchet-lab",
				PRNumber:   42,
				Token:      "ghp_testtoken",
				Actor:      "renovate[bot]",
			},
		},
		{
			name: "empty_token",
			cfg: PRCommentContext{
				APIBaseURL: srv.URL,
				RepoOwner:  "Kesab2909",
				RepoName:   "ratchet-lab",
				PRNumber:   42,
				Token:      "   ",
			},
		},
		{
			name: "non_PR_number_zero",
			cfg: PRCommentContext{
				APIBaseURL: srv.URL,
				RepoOwner:  "Kesab2909",
				RepoName:   "ratchet-lab",
				PRNumber:   0,
				Token:      "ghp_testtoken",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			skip, reason := ShouldSkipPRComment(tc.cfg)
			if !skip || reason == "" {
				t.Fatalf("ShouldSkipPRComment(%+v) = (%v, %q), want (true, non-empty)", tc.cfg, skip, reason)
			}

			out, err := UpsertPRComment(context.Background(), tc.cfg, PRCommentMarker+"\nhello")
			if err != nil {
				t.Fatalf("UpsertPRComment() unexpected error: %v", err)
			}
			if !out.Skipped || out.Action != "skipped" {
				t.Fatalf("UpsertPRComment() outcome = %+v, want Skipped=true Action=skipped", out)
			}
		})
	}

	if got := requestCount.Load(); got != 0 {
		t.Fatalf("expected 0 HTTP requests for skipped contexts, got %d", got)
	}
}

func TestUpsertPRCommentCreateThenUpdateIdempotent(t *testing.T) {
	var comments []githubIssueComment
	var methods []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer ghp_secret_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/Kesab2909/ratchet-lab/issues/42/comments":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(comments)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/Kesab2909/ratchet-lab/issues/42/comments":
			raw, _ := io.ReadAll(r.Body)
			var payload struct {
				Body string `json:"body"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			created := githubIssueComment{
				ID:      101,
				Body:    payload.Body,
				HTMLURL: "https://github.com/Kesab2909/ratchet-lab/pull/42#issuecomment-101",
			}
			comments = append(comments, created)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(created)
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/Kesab2909/ratchet-lab/issues/comments/101":
			raw, _ := io.ReadAll(r.Body)
			var payload struct {
				Body string `json:"body"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			comments[0].Body = payload.Body
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(comments[0])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := PRCommentContext{
		APIBaseURL: srv.URL,
		RepoOwner:  "Kesab2909",
		RepoName:   "ratchet-lab",
		PRNumber:   42,
		Token:      "ghp_secret_token",
	}

	body1 := PRCommentMarker + "\nRun 1"
	out1, err := UpsertPRComment(context.Background(), cfg, body1)
	if err != nil {
		t.Fatalf("Run 1 UpsertPRComment error: %v", err)
	}
	if out1.Action != "created" || out1.CommentID != 101 || out1.Skipped {
		t.Fatalf("Run 1 outcome = %+v, want created/101", out1)
	}

	body2 := PRCommentMarker + "\nRun 2 updated"
	out2, err := UpsertPRComment(context.Background(), cfg, body2)
	if err != nil {
		t.Fatalf("Run 2 UpsertPRComment error: %v", err)
	}
	if out2.Action != "updated" || out2.CommentID != 101 || out2.Skipped {
		t.Fatalf("Run 2 outcome = %+v, want updated/101", out2)
	}

	if len(comments) != 1 {
		t.Fatalf("expected exactly 1 comment on thread after update, got %d", len(comments))
	}
	if comments[0].Body != body2 {
		t.Fatalf("updated comment body = %q, want %q", comments[0].Body, body2)
	}
	if len(methods) != 4 || methods[1] != "POST /repos/Kesab2909/ratchet-lab/issues/42/comments" || methods[3] != "PATCH /repos/Kesab2909/ratchet-lab/issues/comments/101" {
		t.Fatalf("unexpected HTTP call sequence: %v", methods)
	}
}

func TestUpsertPRComment403DegradesGracefullyAndRejectsRemoteHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
	}))
	defer srv.Close()

	out, err := UpsertPRComment(context.Background(), PRCommentContext{
		APIBaseURL: srv.URL,
		RepoOwner:  "Kesab2909",
		RepoName:   "ratchet-lab",
		PRNumber:   42,
		Token:      "ghs_readonly",
	}, PRCommentMarker+"\ntest")
	if err != nil {
		t.Fatalf("403 Forbidden should degrade gracefully, got error: %v", err)
	}
	if !out.Skipped || out.Action != "skipped" {
		t.Fatalf("expected Skipped=true Action=skipped on 403, got %+v", out)
	}

	if _, err := UpsertPRComment(context.Background(), PRCommentContext{
		APIBaseURL: "http://evil.example.com",
		RepoOwner:  "Kesab2909",
		RepoName:   "ratchet-lab",
		PRNumber:   42,
		Token:      "ghp_token",
	}, PRCommentMarker+"\ntest"); err == nil {
		t.Fatalf("expected error for insecure remote http:// APIBaseURL, got nil")
	}
}

func TestRenderPRCommentContentSanitizationAndCap(t *testing.T) {
	pkOld, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]")
	pkNew, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.test.steps[actions/checkout]")
	dh := model.ComputeDetailHash("uses: actions/checkout@v4")

	receipt := engine.EvaluationReceipt{
		ExitCode:            model.ExitRegressions,
		Verdict:             "block",
		BlockingCount:       1,
		NewCount:            1,
		LegacyModifiedCount: 1,
		BaseAheadWarning:    true,
		DecisionHash:        "0123456789abcdef0123456789abcdef",
		RunURL:              "https://github.com/Kesab2909/ratchet-lab/actions/runs/123",
		Records: []model.MatchRecord{
			{
				Finding: model.Finding{
					PrimaryKey: pkNew,
					Tool:       "zizmor",
					RuleID:     "unpinned-uses",
					File:       ".github/workflows/ci.yml",
					Span:       model.SourceSpan{StartLine: 12},
					Severity:   model.SeverityHigh,
					DetailHash: dh,
					Message:    "<script>alert(1)</script> ping @security team",
				},
				Classification: model.ClassNew,
				Blocking:       true,
			},
			{
				Finding: model.Finding{
					PrimaryKey: pkOld,
					Tool:       "zizmor",
					RuleID:     "unpinned-uses",
					File:       ".github/workflows/ci.yml",
					Span:       model.SourceSpan{StartLine: 8},
					Severity:   model.SeverityMedium,
					DetailHash: model.ComputeDetailHash("uses: actions/checkout@v3"),
					Message:    "bumped action ref",
				},
				Classification:    model.ClassLegacyModified,
				SeverityEscalated: false,
			},
		},
		ResolvedDebt: []engine.ResolvedDebtRecord{
			{
				Entry: model.BaselineEntry{
					PrimaryKey: pkOld,
					DetailHash: dh,
				},
			},
		},
	}

	rendered := RenderPRComment(receipt, AnnotationOptions{})
	if !strings.HasPrefix(rendered, PRCommentMarker+"\n") {
		t.Fatalf("comment missing leading marker")
	}
	for _, want := range []string{
		"#### Legacy-Modified Findings (1)",
		"**Target Branch Advanced:**",
		"**Possible Unmapped Rename:**",
		"ratchet rebase --map",
		"#### Blocking Findings (1)",
		"&lt;script&gt;",
		"&#64;security",
		"[Full Step Summary](https://github.com/Kesab2909/ratchet-lab/actions/runs/123)",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered comment missing %q\nGot:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "<script>") || strings.Contains(rendered, "@security") {
		t.Fatalf("rendered comment failed HTML/mention neutralization:\n%s", rendered)
	}

	// Verify byte-ceiling truncation on huge input.
	hugeMsg := strings.Repeat("A", SafePRCommentMaxBytes+5000)
	var many []model.MatchRecord
	for i := 0; i < 10; i++ {
		many = append(many, model.MatchRecord{
			Finding: model.Finding{
				PrimaryKey: pkNew,
				Tool:       "zizmor",
				RuleID:     "unpinned-uses",
				File:       ".github/workflows/ci.yml",
				Span:       model.SourceSpan{StartLine: i + 1},
				Severity:   model.SeverityHigh,
				DetailHash: dh,
				Message:    hugeMsg,
			},
			Classification: model.ClassNew,
			Blocking:       true,
		})
	}
	receipt.Records = many
	receipt.BlockingCount = len(many)
	// Ensure we exceed SafePRCommentMaxBytes before truncation by having long rule IDs/paths if needed;
	// verify rendered output is always <= SafePRCommentMaxBytes.
	capped := RenderPRComment(receipt, AnnotationOptions{})
	if len(capped) > SafePRCommentMaxBytes {
		t.Fatalf("rendered comment length %d exceeds SafePRCommentMaxBytes (%d)", len(capped), SafePRCommentMaxBytes)
	}
}
