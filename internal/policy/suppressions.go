package policy

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

// SuppressionKind identifies the category of inline or ignore-file scanner suppression.
type SuppressionKind string

const (
	SuppressionZizmor     SuppressionKind = "zizmor-inline"
	SuppressionCheckov    SuppressionKind = "checkov-inline"
	SuppressionTrivy      SuppressionKind = "trivy-inline"
	SuppressionGitleaks   SuppressionKind = "gitleaks-inline"
	SuppressionIgnoreFile SuppressionKind = "ignore-file"
)

// SuppressionFinding records a single newly added scanner suppression in a diff.
type SuppressionFinding struct {
	Kind      SuppressionKind `json:"kind"`
	Tool      string          `json:"tool"`
	File      string          `json:"file"`
	Line      int             `json:"line"`
	Directive string          `json:"directive"`
}

// SuppressionAuditResult summarizes newly introduced suppressions and enforcement outcome.
type SuppressionAuditResult struct {
	Mode        model.Mode           `json:"mode"`
	MaxNew      int                  `json:"max_new"`
	NewCount    int                  `json:"new_count"`
	ExcessCount int                  `json:"excess_count"`
	Blocking    bool                 `json:"blocking"`
	Added       []SuppressionFinding `json:"added"`
}

var (
	reZizmorDirective   = regexp.MustCompile(`(?i)#\s*zizmor:\s*ignore(?:\[[^\]]*\])?`)
	reCheckovDirective  = regexp.MustCompile(`(?i)#\s*checkov:\s*(?:skip|ignore)(?:=[^\s#]+)?`)
	reTrivyDirective    = regexp.MustCompile(`(?i)#\s*trivy:\s*ignore(?::[^\s#]+)?`)
	reGitleaksDirective = regexp.MustCompile(`(?i)(?:#|//|/\*)\s*gitleaks:\s*allow(?:\s*\*/)?`)
	reHunkHeader        = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)
)

// AuditUnifiedDiff parses a unified Git diff within HardMaxSARIFBytes and detects newly added
// inline suppressions and ignore-file entries under cfg.
func AuditUnifiedDiff(diffBytes []byte, cfg SuppressionsPolicy) (SuppressionAuditResult, error) {
	return auditUnifiedDiffBounded(diffBytes, cfg, ingest.HardMaxSARIFBytes)
}

func auditUnifiedDiffBounded(diffBytes []byte, cfg SuppressionsPolicy, maxBytes int64) (SuppressionAuditResult, error) {
	if !cfg.Mode.IsValid() {
		return SuppressionAuditResult{}, fmt.Errorf("%w: invalid suppressions.mode %q", ErrInvalidPolicy, cfg.Mode)
	}
	if cfg.MaxNew < 0 {
		return SuppressionAuditResult{}, fmt.Errorf("%w: suppressions.max_new must be >= 0, got %d", ErrInvalidPolicy, cfg.MaxNew)
	}

	bounded, err := ingest.ReadBounded(bytes.NewReader(diffBytes), maxBytes)
	if err != nil {
		return SuppressionAuditResult{}, err
	}

	text := strings.ReplaceAll(string(bounded), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	added := make([]SuppressionFinding, 0)
	currentFile := ""
	currentNewLine := 0

	for _, line := range lines {
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "+++ ") {
			target := strings.TrimPrefix(line, "+++ ")
			if target == "/dev/null" {
				currentFile = ""
				continue
			}
			target = strings.TrimPrefix(target, "b/")
			clean, err := ingest.SanitizeArtifactPath(target)
			if err != nil {
				return SuppressionAuditResult{}, err
			}
			currentFile = clean
			currentNewLine = 0
			continue
		}

		if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "diff --git ") || strings.HasPrefix(line, "index ") {
			continue
		}

		if strings.HasPrefix(line, "@@ ") {
			if m := reHunkHeader.FindStringSubmatch(line); len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
					currentNewLine = n
				}
			}
			continue
		}

		if currentFile == "" {
			continue
		}

		switch line[0] {
		case '+':
			if currentNewLine < 1 {
				currentNewLine = 1
			}
			content := line[1:]
			if isIgnoreFile(currentFile) {
				trimmed := strings.TrimSpace(content)
				if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
					added = append(added, SuppressionFinding{
						Kind:      SuppressionIgnoreFile,
						Tool:      toolForIgnoreFile(currentFile),
						File:      currentFile,
						Line:      currentNewLine,
						Directive: ingest.SanitizeString(trimmed, 256),
					})
				}
			} else {
				added = append(added, scanInlineDirectives(currentFile, currentNewLine, content)...)
			}
			currentNewLine++

		case ' ':
			currentNewLine++
		case '-':
			// Removed lines do not advance HEAD line numbers and never trigger new-suppression findings.
		}
	}

	slices.SortFunc(added, func(a, b SuppressionFinding) int {
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return cmp.Compare(a.Directive, b.Directive)
	})

	newCount := len(added)
	excess := max(0, newCount-cfg.MaxNew)
	blocking := cfg.Mode == model.ModeEnforce && newCount > cfg.MaxNew

	return SuppressionAuditResult{
		Mode:        cfg.Mode,
		MaxNew:      cfg.MaxNew,
		NewCount:    newCount,
		ExcessCount: excess,
		Blocking:    blocking,
		Added:       added,
	}, nil
}

// AuditRepoSuppressions runs `git diff -U0 --no-ext-diff <baseRef> <headRef> --` on repo
// and audits newly added suppressions within HardMaxSARIFBytes.
func AuditRepoSuppressions(
	ctx context.Context,
	repo *gitctx.Repo,
	baseRef string,
	headRef string,
	cfg SuppressionsPolicy,
) (SuppressionAuditResult, error) {
	if repo == nil {
		return SuppressionAuditResult{}, fmt.Errorf("audit suppressions: nil git repo")
	}
	if err := gitctx.ValidateGitRef(baseRef); err != nil {
		return SuppressionAuditResult{}, err
	}
	if err := gitctx.ValidateGitRef(headRef); err != nil {
		return SuppressionAuditResult{}, err
	}

	cmd := exec.CommandContext(ctx, "git", "diff", "-U0", "--no-ext-diff", baseRef, headRef, "--")
	cmd.Dir = repo.Root()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return SuppressionAuditResult{}, fmt.Errorf("%w: stdout pipe: %v", gitctx.ErrGitCommandFailed, err)
	}
	if err := cmd.Start(); err != nil {
		return SuppressionAuditResult{}, fmt.Errorf("%w: start git diff: %v", gitctx.ErrGitCommandFailed, err)
	}

	diffBytes, readErr := ingest.ReadBounded(stdout, ingest.HardMaxSARIFBytes)
	if readErr != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return SuppressionAuditResult{}, readErr
	}
	if err := cmd.Wait(); err != nil {
		return SuppressionAuditResult{}, fmt.Errorf("%w: git diff failed: %v", gitctx.ErrGitCommandFailed, err)
	}

	return AuditUnifiedDiff(diffBytes, cfg)
}

func scanInlineDirectives(file string, line int, content string) []SuppressionFinding {
	var out []SuppressionFinding
	checks := []struct {
		re   *regexp.Regexp
		kind SuppressionKind
		tool string
	}{
		{re: reZizmorDirective, kind: SuppressionZizmor, tool: "zizmor"},
		{re: reCheckovDirective, kind: SuppressionCheckov, tool: "checkov"},
		{re: reTrivyDirective, kind: SuppressionTrivy, tool: "trivy"},
		{re: reGitleaksDirective, kind: SuppressionGitleaks, tool: "gitleaks"},
	}

	for _, chk := range checks {
		for _, match := range chk.re.FindAllString(content, -1) {
			out = append(out, SuppressionFinding{
				Kind:      chk.kind,
				Tool:      chk.tool,
				File:      file,
				Line:      line,
				Directive: ingest.SanitizeString(strings.TrimSpace(match), 256),
			})
		}
	}
	return out
}

func isIgnoreFile(relPOSIX string) bool {
	base := strings.ToLower(path.Base(relPOSIX))
	switch base {
	case ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml", ".gitleaksignore":
		return true
	default:
		return false
	}
}

func toolForIgnoreFile(relPOSIX string) string {
	base := strings.ToLower(path.Base(relPOSIX))
	if strings.HasPrefix(base, ".gitleaksignore") {
		return "gitleaks"
	}
	return "trivy"
}
