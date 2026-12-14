package emit

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// GitHubCommentMaxBytes is the maximum byte size for GitHub PR comments (64 KiB).
	GitHubCommentMaxBytes = 65_536
	// GitHubStepSummaryMaxBytes is the maximum byte size for $GITHUB_STEP_SUMMARY (1 MiB).
	GitHubStepSummaryMaxBytes = 1_048_576
	// GitHubAnnotationMaxBytes is the maximum byte size for a single GitHub Actions annotation message.
	GitHubAnnotationMaxBytes = 4_096
)

var (
	reMention   = regexp.MustCompile(`@([A-Za-z0-9_-])`)
	reIssueHash = regexp.MustCompile(`#([0-9]+)`)
	reIssueGH   = regexp.MustCompile(`(?i)\b(gh)-([0-9]+)`)
)

// StripDangerousUnicode removes zero-width, BOM, and bidirectional override characters
// (U+200B..U+200F, U+202A..U+202E, U+2066..U+2069, U+FEFF) to prevent Trojan Source spoofing.
func StripDangerousUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isDangerousUnicode(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isDangerousUnicode(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0xFEFF
}

// SanitizeSingleLine strips dangerous Unicode and control characters, normalizes whitespace to
// single spaces, and truncates safely on UTF-8 rune boundaries to maxBytes (when maxBytes > 0).
func SanitizeSingleLine(s string, maxBytes int) string {
	cleaned := StripDangerousUnicode(s)
	var b strings.Builder
	b.Grow(len(cleaned))

	pendingSpace := false
	for _, r := range cleaned {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}

	out := strings.TrimSpace(b.String())
	if maxBytes > 0 {
		out = truncateUTF8(out, maxBytes)
	}
	return out
}

// EscapeWorkflowCommandData escapes GitHub Actions workflow-command message data:
// % -> %25, \r -> %0D, \n -> %0A (after stripping dangerous Unicode and other control chars).
func EscapeWorkflowCommandData(s string) string {
	cleaned := stripControlExceptCRLF(StripDangerousUnicode(s))
	r := strings.NewReplacer(
		"%", "%25",
		"\r", "%0D",
		"\n", "%0A",
	)
	return r.Replace(cleaned)
}

// EscapeWorkflowCommandProperty escapes GitHub Actions workflow-command property values:
// % -> %25, \r -> %0D, \n -> %0A, : -> %3A, , -> %2C.
func EscapeWorkflowCommandProperty(s string) string {
	cleaned := stripControlExceptCRLF(StripDangerousUnicode(s))
	r := strings.NewReplacer(
		"%", "%25",
		"\r", "%0D",
		"\n", "%0A",
		":", "%3A",
		",", "%2C",
	)
	return r.Replace(cleaned)
}

// FormatAnnotationLine emits a single-line GitHub Actions workflow command annotation
// immune to command/property breakout.
func FormatAnnotationLine(level string, file string, line int, col int, title string, message string) string {
	normLevel := strings.ToLower(strings.TrimSpace(level))
	switch normLevel {
	case "error", "warning", "notice":
	default:
		normLevel = "warning"
	}

	var props []string
	if file != "" {
		props = append(props, "file="+EscapeWorkflowCommandProperty(file))
	}
	if line > 0 {
		props = append(props, fmt.Sprintf("line=%d", line))
	}
	if col > 0 {
		props = append(props, fmt.Sprintf("col=%d", col))
	}
	if title != "" {
		props = append(props, "title="+EscapeWorkflowCommandProperty(title))
	}

	escapedMsg := EscapeWorkflowCommandData(message)
	escapedMsg = truncateUTF8(escapedMsg, GitHubAnnotationMaxBytes)

	if len(props) == 0 {
		return fmt.Sprintf("::%s::%s", normLevel, escapedMsg)
	}
	return fmt.Sprintf("::%s %s::%s", normLevel, strings.Join(props, ","), escapedMsg)
}

// FormatCodeSpan wraps s in a Markdown inline code span with enough backticks to prevent breakout.
func FormatCodeSpan(s string) string {
	cleaned := SanitizeSingleLine(s, 0)
	if cleaned == "" {
		return "` `"
	}

	maxRun := 0
	curRun := 0
	for i := 0; i < len(cleaned); i++ {
		if cleaned[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}

	fence := strings.Repeat("`", maxRun+1)
	if strings.HasPrefix(cleaned, "`") || strings.HasSuffix(cleaned, "`") {
		return fence + " " + cleaned + " " + fence
	}
	return fence + cleaned + fence
}

// SanitizeMarkdownText neutralizes HTML tags, @mentions, and #123 / GH-123 issue cross-references
// while stripping dangerous Unicode and control characters.
func SanitizeMarkdownText(s string) string {
	cleaned := StripDangerousUnicode(s)
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")

	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if r < 0x20 && r != '\n' && r != '\t' {
			continue
		}
		if r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}

	out := b.String()
	out = strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
	).Replace(out)

	out = reIssueHash.ReplaceAllString(out, "&#35;$1")
	out = reMention.ReplaceAllString(out, "&#64;$1")
	out = reIssueGH.ReplaceAllString(out, "$1&#45;$2")
	return out
}

// SanitizeTableCell sanitizes s for safe rendering inside a Markdown table cell.
func SanitizeTableCell(s string, maxBytes int) string {
	out := SanitizeMarkdownText(s)
	out = strings.ReplaceAll(out, "\n", " ")
	out = strings.ReplaceAll(out, "\t", " ")
	out = strings.ReplaceAll(out, "|", "&#124;")
	out = strings.TrimSpace(out)
	if maxBytes > 0 {
		out = truncateUTF8(out, maxBytes)
	}
	return out
}

// TruncateMarkdownWithNotice truncates markdown on valid UTF-8 rune boundaries so
// len(result) <= maxBytes, appending notice when truncation occurs.
func TruncateMarkdownWithNotice(markdown string, maxBytes int, notice string) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(markdown) <= maxBytes {
		return markdown
	}
	if len(notice) >= maxBytes {
		return truncateUTF8(notice, maxBytes)
	}
	prefix := truncateUTF8(markdown, maxBytes-len(notice))
	return prefix + notice
}

func stripControlExceptCRLF(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r < 0x20 && r != '\r' && r != '\n') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i, r := range s {
		rLen := utf8.RuneLen(r)
		if i+rLen > maxBytes {
			break
		}
		cut = i + rLen
	}
	return s[:cut]
}
