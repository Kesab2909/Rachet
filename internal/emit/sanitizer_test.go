package emit

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStageS17WorkflowCommandInjection(t *testing.T) {
	line := FormatAnnotationLine(
		"error",
		"workflows/ci.yml%0A::set-env name=HACK::1\n:bad,path",
		10,
		2,
		"Rule:1,2\n::add-mask::secret",
		"Msg\r\n::warning::spoof",
	)

	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("annotation line contains raw CR/LF: %q", line)
	}
	parts := strings.SplitN(strings.TrimPrefix(line, "::"), "::", 2)
	if len(parts) != 2 || strings.Contains(parts[0], "::") {
		t.Fatalf("property section contains unescaped '::': %q", line)
	}
	for _, wantSub := range []string{"%250A", "%3A", "%2C", "%0A", "%0D"} {
		if !strings.Contains(line, wantSub) {
			t.Fatalf("annotation line %q missing expected escaped sequence %q", line, wantSub)
		}
	}
	if !strings.HasPrefix(line, "::error file=") {
		t.Fatalf("unexpected annotation prefix: %q", line)
	}

	// Unknown level defaults to warning
	warnLine := FormatAnnotationLine("critical", "a.go", 1, 0, "", "hello")
	if !strings.HasPrefix(warnLine, "::warning file=a.go,line=1::hello") {
		t.Fatalf("unexpected default level annotation: %q", warnLine)
	}
}

func TestStripDangerousUnicodeAndControlChars(t *testing.T) {
	in := "safe\u202eevil\u200btext\ufeff\u2066!\x00\x1b[31m"
	gotUnicode := StripDangerousUnicode(in)
	if gotUnicode != "safeeviltext!\x00\x1b[31m" {
		t.Fatalf("StripDangerousUnicode() = %q", gotUnicode)
	}

	gotSingle := SanitizeSingleLine(in+"\r\nnext\tline", 100)
	if gotSingle != "safeeviltext![31m next line" {
		t.Fatalf("SanitizeSingleLine() = %q", gotSingle)
	}
}

func TestMarkdownHTMLMentionIssueAndCodeSpanSanitization(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "HTML script and img injection",
			in:   `<script>alert(1)</script><img src=x onerror="alert(1)">`,
			want: `&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=x onerror=&quot;alert(1)&quot;&gt;`,
		},
		{
			name: "mentions and issue cross-references",
			in:   `ping @octocat and @org/security about #1234 and GH-99`,
			want: `ping &#64;octocat and &#64;org/security about &#35;1234 and GH&#45;99`,
		},
		{
			name: "amp escaped before entities",
			in:   `a & b < c`,
			want: `a &amp; b &lt; c`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeMarkdownText(tc.in); got != tc.want {
				t.Fatalf("SanitizeMarkdownText() = %q, want %q", got, tc.want)
			}
		})
	}

	// FormatCodeSpan tests
	codeTests := []struct {
		in   string
		want string
	}{
		{in: "simple", want: "`simple`"},
		{in: "a`b", want: "``a`b``"},
		{in: "`leading", want: "`` `leading ``"},
		{in: "trailing```", want: "```` trailing``` ````"},
		{in: "", want: "` `"},
	}
	for _, tc := range codeTests {
		if got := FormatCodeSpan(tc.in); got != tc.want {
			t.Errorf("FormatCodeSpan(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// SanitizeTableCell escapes | and newlines
	cell := SanitizeTableCell("col1 | col2\nline2\t@team", 100)
	if strings.Contains(cell, "|") || strings.ContainsAny(cell, "\n\t") || !strings.Contains(cell, "&#124;") || !strings.Contains(cell, "&#64;team") {
		t.Fatalf("SanitizeTableCell() = %q", cell)
	}
}

func TestTruncateMarkdownWithNotice(t *testing.T) {
	notice := "\n...(truncated)"
	// 5 emojis = 20 bytes + ASCII
	md := "🔒🔒🔒🔒🔒 hello world"

	for maxBytes := 1; maxBytes <= len(md)+5; maxBytes++ {
		out := TruncateMarkdownWithNotice(md, maxBytes, notice)
		if len(out) > maxBytes {
			t.Fatalf("maxBytes=%d: len(out)=%d > maxBytes (%q)", maxBytes, len(out), out)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("maxBytes=%d: invalid UTF-8 output: %q", maxBytes, out)
		}
	}

	if out := TruncateMarkdownWithNotice(md, 0, notice); out != "" {
		t.Fatalf("maxBytes=0: got %q, want empty", out)
	}
	if out := TruncateMarkdownWithNotice("short", 100, notice); out != "short" {
		t.Fatalf("untruncated: got %q, want short", out)
	}
}
