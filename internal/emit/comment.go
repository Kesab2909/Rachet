package emit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

const (
	// PRCommentMarker identifies Ratchet's idempotent PR comment for in-place updates.
	PRCommentMarker = "<!-- ratchet:pr-comment:v1 -->"

	// SafePRCommentMaxBytes leaves 512 bytes headroom below GitHub's 65,536-byte comment limit.
	SafePRCommentMaxBytes = GitHubCommentMaxBytes - 512

	// DefaultGitHubAPIBaseURL is the default GitHub REST API endpoint.
	DefaultGitHubAPIBaseURL = "https://api.github.com"

	maxCommentListPages    = 10
	maxGitHubResponseBytes = 4 * 1024 * 1024
	defaultHTTPTimeout     = 15 * time.Second
)

// PRCommentContext configures GitHub PR comment upserts and fork/bot safety checks.
type PRCommentContext struct {
	APIBaseURL string
	RepoOwner  string
	RepoName   string
	PRNumber   int
	Token      string
	IsFork     bool
	PRAuthor   string
	Actor      string
	HTTPClient *http.Client
}

// PRCommentOutcome reports whether a PR comment was created, updated, or safely skipped.
type PRCommentOutcome struct {
	Skipped    bool
	SkipReason string
	Action     string
	CommentID  int64
	CommentURL string
	BodyBytes  int
}

type githubIssueComment struct {
	ID      int64  `json:"id"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

// ShouldSkipPRComment enforces Stage S10 fork, dependency-bot, and missing-token safety guards.
func ShouldSkipPRComment(ctx PRCommentContext) (bool, string) {
	if ctx.IsFork {
		return true, "fork PR context (read-only token)"
	}
	if isBotAuthor(ctx.PRAuthor) || isBotAuthor(ctx.Actor) {
		return true, "automated dependency bot PR context"
	}
	if strings.TrimSpace(ctx.Token) == "" {
		return true, "no GitHub token configured"
	}
	if ctx.PRNumber <= 0 || strings.TrimSpace(ctx.RepoOwner) == "" || strings.TrimSpace(ctx.RepoName) == "" {
		return true, "non-PR or incomplete repository context"
	}
	return false, ""
}

func isBotAuthor(actor string) bool {
	norm := strings.ToLower(strings.TrimSpace(actor))
	return norm == "dependabot[bot]" || norm == "renovate[bot]"
}

// RenderPRComment renders a deterministic, sanitized, bounded Markdown PR comment.
func RenderPRComment(receipt engine.EvaluationReceipt, opts AnnotationOptions) string {
	var b strings.Builder

	b.WriteString(PRCommentMarker)
	b.WriteString("\n")

	verdictLabel := "PASS"
	if strings.EqualFold(receipt.Verdict, "block") || receipt.ExitCode != model.ExitPass {
		verdictLabel = "BLOCK"
	}
	fmt.Fprintf(&b, "### Ratchet Pre-Merge Security Gate — %s\n\n", verdictLabel)

	modeLabel := "configured"
	if receipt.BootstrapMode {
		modeLabel = "bootstrap-shadow"
	}

	shortHash := receipt.DecisionHash
	if len(shortHash) > 16 {
		shortHash = shortHash[:16]
	}
	if shortHash == "" {
		shortHash = "none"
	}

	summaryRef := "See `$GITHUB_STEP_SUMMARY` for full details."
	if isValidHTTPSURL(receipt.RunURL) {
		summaryRef = fmt.Sprintf("[Full Step Summary](%s)", strings.TrimSpace(receipt.RunURL))
	}

	fmt.Fprintf(&b, "**Mode:** %s | **Decision Hash:** %s | %s\n\n",
		FormatCodeSpan(modeLabel),
		FormatCodeSpan(shortHash),
		summaryRef,
	)

	if receipt.BootstrapMode {
		b.WriteString("> **Bootstrap Shadow Mode:** No baseline existed on the target branch; findings are reported without blocking.\n\n")
	}

	if receipt.BaseAheadWarning {
		b.WriteString("> **Target Branch Advanced:** `origin/<target>` moved ahead of this PR's merge-base. Rebase onto the latest target branch (`git fetch origin && git rebase origin/<target>`) to pick up updated baseline/policy rules.\n\n")
	}

	if receipt.LegacyModifiedCount > 0 {
		modRecords := collectRecordsByClass(receipt.Records, model.ClassLegacyModified)
		fmt.Fprintf(&b, "#### Legacy-Modified Findings (%d)\n\n", receipt.LegacyModifiedCount)
		b.WriteString("| Tool | Rule | Location | Escalated | Message |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		limit := len(modRecords)
		if limit > 25 {
			limit = 25
		}
		for _, rec := range modRecords[:limit] {
			loc := fmt.Sprintf("%s:%d", rec.Finding.File, rec.Finding.Span.StartLine)
			escalated := "no"
			if rec.SeverityEscalated {
				if rec.Blocking {
					escalated = "yes (blocking)"
				} else {
					escalated = "yes"
				}
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				SanitizeTableCell(rec.Finding.Tool, 64),
				FormatCodeSpan(rec.Finding.RuleID),
				FormatCodeSpan(loc),
				escalated,
				SanitizeTableCell(rec.Finding.Message, 256),
			)
		}
		if len(modRecords) > limit {
			fmt.Fprintf(&b, "\n_Showing %d of %d legacy-modified findings. See `$GITHUB_STEP_SUMMARY` for the full list._\n", limit, len(modRecords))
		}
		b.WriteString("\n")
	}

	if renameHints := findRenameHints(receipt); len(renameHints) > 0 {
		for _, hint := range renameHints {
			fmt.Fprintf(&b, "> **Possible Unmapped Rename:** Finding %s shares an identical detail hash with unconsumed baseline entry %s. If this was a step or resource rename, run %s.\n\n",
				FormatCodeSpan(hint.newPK),
				FormatCodeSpan(hint.oldPK),
				FormatCodeSpan(fmt.Sprintf("ratchet rebase --map %s=%s", hint.oldPK, hint.newPK)),
			)
		}
	}

	if receipt.BlockingCount > 0 {
		blocking := collectBlockingRecords(receipt.Records)
		fmt.Fprintf(&b, "#### Blocking Findings (%d)\n\n", receipt.BlockingCount)
		b.WriteString("| Severity | Tool | Rule | Location | Message & Fix Hint |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		limit := len(blocking)
		if limit > 25 {
			limit = 25
		}
		for _, rec := range blocking[:limit] {
			loc := fmt.Sprintf("%s:%d", rec.Finding.File, rec.Finding.Span.StartLine)
			hint := lookupFixHint(rec.Finding.RuleID, opts.FixHints)
			msg := rec.Finding.Message
			if hint != "" {
				msg += " — Hint: " + hint
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				SanitizeTableCell(strings.ToUpper(rec.Finding.Severity.String()), 16),
				SanitizeTableCell(rec.Finding.Tool, 64),
				FormatCodeSpan(rec.Finding.RuleID),
				FormatCodeSpan(loc),
				SanitizeTableCell(msg, 300),
			)
		}
		if len(blocking) > limit {
			fmt.Fprintf(&b, "\n_Showing top %d of %d blocking findings. See `$GITHUB_STEP_SUMMARY` for the full list._\n", limit, len(blocking))
		}
		b.WriteString("\n")
	}

	suppCount := 0
	if receipt.SuppressionAudit != nil {
		suppCount = receipt.SuppressionAudit.NewCount
	}

	b.WriteString("| Metric | Count |\n")
	b.WriteString("| --- | ---: |\n")
	fmt.Fprintf(&b, "| Blocking | %d |\n", receipt.BlockingCount)
	fmt.Fprintf(&b, "| New | %d |\n", receipt.NewCount)
	fmt.Fprintf(&b, "| Legacy-Modified | %d |\n", receipt.LegacyModifiedCount)
	fmt.Fprintf(&b, "| Legacy Baselined | %d |\n", receipt.LegacyCount)
	fmt.Fprintf(&b, "| Waived | %d |\n", receipt.WaivedCount)
	fmt.Fprintf(&b, "| New Inline Suppressions | %d |\n", suppCount)

	const truncNotice = "\n\n> **Truncated:** Comment exceeded GitHub size limit. View full results in **$GITHUB_STEP_SUMMARY**.\n"
	return TruncateMarkdownWithNotice(b.String(), SafePRCommentMaxBytes, truncNotice)
}

// UpsertPRComment idempotently creates or updates Ratchet's PR comment via the GitHub REST API.
func UpsertPRComment(ctx context.Context, cfg PRCommentContext, body string) (PRCommentOutcome, error) {
	if skip, reason := ShouldSkipPRComment(cfg); skip {
		return PRCommentOutcome{
			Skipped:    true,
			SkipReason: reason,
			Action:     "skipped",
		}, nil
	}

	baseURL, err := validateGitHubAPIBaseURL(cfg.APIBaseURL)
	if err != nil {
		return PRCommentOutcome{}, err
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	owner := url.PathEscape(strings.TrimSpace(cfg.RepoOwner))
	repo := url.PathEscape(strings.TrimSpace(cfg.RepoName))

	existingID, skippedOutcome, err := findExistingRatchetComment(ctx, client, baseURL, cfg.Token, owner, repo, cfg.PRNumber)
	if err != nil {
		return PRCommentOutcome{}, err
	}
	if skippedOutcome != nil {
		return *skippedOutcome, nil
	}

	payloadBytes, err := json.Marshal(struct {
		Body string `json:"body"`
	}{Body: body})
	if err != nil {
		return PRCommentOutcome{}, fmt.Errorf("marshal PR comment payload: %w", err)
	}

	method := http.MethodPost
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", baseURL, owner, repo, cfg.PRNumber)
	action := "created"
	if existingID > 0 {
		method = http.MethodPatch
		endpoint = fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d", baseURL, owner, repo, existingID)
		action = "updated"
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return PRCommentOutcome{}, fmt.Errorf("build PR comment request: %w", err)
	}
	setGitHubHeaders(req, cfg.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return PRCommentOutcome{}, fmt.Errorf("execute PR comment %s: %w", method, err)
	}
	defer resp.Body.Close()

	respBytes, readErr := ingest.ReadBounded(resp.Body, maxGitHubResponseBytes)
	if readErr != nil {
		return PRCommentOutcome{}, fmt.Errorf("read PR comment %s response: %w", method, readErr)
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return PRCommentOutcome{
			Skipped:    true,
			SkipReason: fmt.Sprintf("GitHub API returned HTTP %d (read-only token or missing permission)", resp.StatusCode),
			Action:     "skipped",
		}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PRCommentOutcome{}, fmt.Errorf("GitHub API %s %s failed with HTTP %d: %s", method, endpoint, resp.StatusCode, SanitizeSingleLine(string(respBytes), 256))
	}

	var saved githubIssueComment
	if err := json.Unmarshal(respBytes, &saved); err != nil {
		return PRCommentOutcome{}, fmt.Errorf("decode GitHub comment response: %w", err)
	}

	return PRCommentOutcome{
		Action:     action,
		CommentID:  saved.ID,
		CommentURL: saved.HTMLURL,
		BodyBytes:  len(body),
	}, nil
}

func findExistingRatchetComment(ctx context.Context, client *http.Client, baseURL, token, owner, repo string, prNumber int) (int64, *PRCommentOutcome, error) {
	var matchedID int64

	for page := 1; page <= maxCommentListPages; page++ {
		endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments?per_page=100&page=%d", baseURL, owner, repo, prNumber, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return 0, nil, fmt.Errorf("build list comments request: %w", err)
		}
		setGitHubHeaders(req, token)

		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("list PR comments: %w", err)
		}

		respBytes, readErr := ingest.ReadBounded(resp.Body, maxGitHubResponseBytes)
		resp.Body.Close()
		if readErr != nil {
			return 0, nil, fmt.Errorf("read list comments response: %w", readErr)
		}

		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			return 0, &PRCommentOutcome{
				Skipped:    true,
				SkipReason: fmt.Sprintf("GitHub API returned HTTP %d (read-only token or missing permission)", resp.StatusCode),
				Action:     "skipped",
			}, nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return 0, nil, fmt.Errorf("GitHub API GET %s failed with HTTP %d: %s", endpoint, resp.StatusCode, SanitizeSingleLine(string(respBytes), 256))
		}

		var comments []githubIssueComment
		if err := json.Unmarshal(respBytes, &comments); err != nil {
			return 0, nil, fmt.Errorf("decode PR comments list: %w", err)
		}

		for _, c := range comments {
			if strings.Contains(c.Body, PRCommentMarker) {
				matchedID = c.ID
			}
		}

		if len(comments) < 100 {
			break
		}
	}

	return matchedID, nil, nil
}

func validateGitHubAPIBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultGitHubAPIBaseURL, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid GitHub API base URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	switch scheme {
	case "https":
		return strings.TrimRight(trimmed, "/"), nil
	case "http":
		if host == "127.0.0.1" || host == "localhost" {
			return strings.TrimRight(trimmed, "/"), nil
		}
		return "", fmt.Errorf("insecure http:// GitHub API base URL rejected for non-localhost host %q", host)
	default:
		return "", fmt.Errorf("unsupported GitHub API URL scheme %q", scheme)
	}
}

func setGitHubHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "ratchet-ci-gate")
}

func isValidHTTPSURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != ""
}

func collectRecordsByClass(records []model.MatchRecord, class model.Classification) []model.MatchRecord {
	var out []model.MatchRecord
	for _, r := range records {
		if r.Classification == class {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, compareMatchRecordsForDisplay)
	return out
}

func collectBlockingRecords(records []model.MatchRecord) []model.MatchRecord {
	var out []model.MatchRecord
	for _, r := range records {
		if r.Blocking {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, compareMatchRecordsForDisplay)
	return out
}

func compareMatchRecordsForDisplay(a, b model.MatchRecord) int {
	if c := cmp.Compare(b.Finding.Severity.Rank(), a.Finding.Severity.Rank()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Finding.PrimaryKey, b.Finding.PrimaryKey); c != 0 {
		return c
	}
	return cmp.Compare(a.Finding.Span.StartLine, b.Finding.Span.StartLine)
}

type renameHint struct {
	oldPK string
	newPK string
}

func findRenameHints(receipt engine.EvaluationReceipt) []renameHint {
	if len(receipt.ResolvedDebt) == 0 || len(receipt.Records) == 0 {
		return nil
	}
	byDetail := make(map[model.DetailHash][]string)
	for _, d := range receipt.ResolvedDebt {
		if d.Entry.DetailHash != "" && d.Entry.PrimaryKey != "" {
			byDetail[d.Entry.DetailHash] = append(byDetail[d.Entry.DetailHash], string(d.Entry.PrimaryKey))
		}
	}
	var hints []renameHint
	seen := make(map[string]bool)
	for _, r := range receipt.Records {
		if r.Classification != model.ClassNew {
			continue
		}
		oldPKs := byDetail[r.Finding.DetailHash]
		for _, oldPK := range oldPKs {
			newPK := string(r.Finding.PrimaryKey)
			if oldPK == newPK {
				continue
			}
			key := oldPK + "=>" + newPK
			if seen[key] {
				continue
			}
			seen[key] = true
			hints = append(hints, renameHint{oldPK: oldPK, newPK: newPK})
			if len(hints) >= 5 {
				return hints
			}
		}
	}
	return hints
}
