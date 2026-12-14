package ingest

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestLimitsAndExitCodes(t *testing.T) {
	def := DefaultLimits()
	if def.MaxSARIFBytes != DefaultMaxSARIFBytes || def.MaxResults != DefaultMaxResults ||
		def.MaxYAMLBytes != MaxYAMLBytes || def.MaxStringLen != MaxStringLen {
		t.Fatalf("DefaultLimits() = %+v, unexpected defaults", def)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultLimits().Validate() unexpected error: %v", err)
	}

	tests := []struct {
		name       string
		maxSARIFMB int
		maxResults int
		wantErr    bool
	}{
		{name: "both zero uses defaults", maxSARIFMB: 0, maxResults: 0, wantErr: false},
		{name: "exact hard ceilings", maxSARIFMB: 64, maxResults: 100_000, wantErr: false},
		{name: "custom valid limits", maxSARIFMB: 8, maxResults: 1000, wantErr: false},
		{name: "exceeds hard SARIF ceiling (65 MiB)", maxSARIFMB: 65, maxResults: 1000, wantErr: true},
		{name: "exceeds hard result ceiling (100001)", maxSARIFMB: 16, maxResults: 100_001, wantErr: true},
		{name: "negative max_sarif_mb", maxSARIFMB: -1, maxResults: 1000, wantErr: true},
		{name: "negative max_results", maxSARIFMB: 16, maxResults: -5, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, err := LimitsFromConfig(tc.maxSARIFMB, tc.maxResults)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidLimitConfig) {
					t.Fatalf("LimitsFromConfig(%d, %d) err = %v, want ErrInvalidLimitConfig", tc.maxSARIFMB, tc.maxResults, err)
				}
				if got := ExitCodeForError(err); got != model.ExitConfigError {
					t.Fatalf("ExitCodeForError(%v) = %v, want ExitConfigError", err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("LimitsFromConfig(%d, %d) unexpected error: %v", tc.maxSARIFMB, tc.maxResults, err)
			}
			if err := l.Validate(); err != nil {
				t.Fatalf("l.Validate() unexpected error: %v", err)
			}
		})
	}

	// Direct Limits.Validate() rejections on YAML and StringLen ceilings
	badYAML := DefaultLimits()
	badYAML.MaxYAMLBytes = MaxYAMLBytes + 1
	if err := badYAML.Validate(); !errors.Is(err, ErrInvalidLimitConfig) {
		t.Fatalf("expected ErrInvalidLimitConfig for MaxYAMLBytes > 1 MiB, got %v", err)
	}

	badStr := DefaultLimits()
	badStr.MaxStringLen = MaxStringLen + 1
	if err := badStr.Validate(); !errors.Is(err, ErrInvalidLimitConfig) {
		t.Fatalf("expected ErrInvalidLimitConfig for MaxStringLen > 4096, got %v", err)
	}

	// ExitCodeForError mapping checks
	if got := ExitCodeForError(nil); got != model.ExitPass {
		t.Fatalf("ExitCodeForError(nil) = %v, want ExitPass", got)
	}
	for _, err := range []error{ErrPayloadTooLarge, ErrResultLimitExceeded, ErrPathTraversal, errors.New("unexpected io error")} {
		if got := ExitCodeForError(err); got != model.ExitScannerError {
			t.Fatalf("ExitCodeForError(%v) = %v, want ExitScannerError", err, got)
		}
	}
}

func TestReadBoundedAndResultCounter(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), 1024)

	// Exact boundary succeeds
	got, err := ReadBounded(bytes.NewReader(payload), 1024)
	if err != nil {
		t.Fatalf("ReadBounded(exact) unexpected error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("ReadBounded(exact) len = %d, want %d", len(got), len(payload))
	}

	// maxBytes + 1 fails closed with ErrPayloadTooLarge
	oversized := bytes.Repeat([]byte("a"), 1025)
	if _, err := ReadBounded(bytes.NewReader(oversized), 1024); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("ReadBounded(max+1) err = %v, want ErrPayloadTooLarge", err)
	}

	// Invalid inputs to ReadBounded
	if _, err := ReadBounded(nil, 1024); err == nil {
		t.Fatal("ReadBounded(nil) expected error, got nil")
	}
	if _, err := ReadBounded(bytes.NewReader(payload), 0); !errors.Is(err, ErrInvalidLimitConfig) {
		t.Fatalf("ReadBounded(0) err = %v, want ErrInvalidLimitConfig", err)
	}

	// ReadBoundedFile on regular file, oversized file, and directory
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "sarif.json")
	if err := os.WriteFile(filePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	fileData, err := ReadBoundedFile(filePath, 1024)
	if err != nil {
		t.Fatalf("ReadBoundedFile(exact) unexpected error: %v", err)
	}
	if !bytes.Equal(fileData, payload) {
		t.Fatal("ReadBoundedFile(exact) content mismatch")
	}
	if _, err := ReadBoundedFile(filePath, 1023); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("ReadBoundedFile(oversized) err = %v, want ErrPayloadTooLarge", err)
	}
	if _, err := ReadBoundedFile(tmpDir, 1024); err == nil {
		t.Fatal("ReadBoundedFile(directory) expected error, got nil")
	}

	// ResultCounter boundary tests
	if _, err := NewResultCounter(0); !errors.Is(err, ErrInvalidLimitConfig) {
		t.Fatalf("NewResultCounter(0) err = %v, want ErrInvalidLimitConfig", err)
	}
	if _, err := NewResultCounter(HardMaxResults + 1); !errors.Is(err, ErrInvalidLimitConfig) {
		t.Fatalf("NewResultCounter(>HardMaxResults) err = %v, want ErrInvalidLimitConfig", err)
	}

	counter, err := NewResultCounter(3)
	if err != nil {
		t.Fatalf("NewResultCounter(3) unexpected error: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := counter.Increment(); err != nil {
			t.Fatalf("Increment() #%d unexpected error: %v", i+1, err)
		}
	}
	if counter.Count() != 3 {
		t.Fatalf("counter.Count() = %d, want 3", counter.Count())
	}
	if err := counter.Increment(); !errors.Is(err, ErrResultLimitExceeded) {
		t.Fatalf("Increment() #4 err = %v, want ErrResultLimitExceeded", err)
	}
}

func TestSanitizeString(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		maxLen int
		want   string
	}{
		{
			name:   "strips control chars preserves tab and newline",
			in:     "hello\x00world\x07!\x1b[31m\r\nline2\tindented\x7f",
			maxLen: 100,
			want:   "helloworld![31m\nline2\tindented",
		},
		{
			name:   "normalizes bare CR to LF",
			in:     "a\rb\r\nc",
			maxLen: 100,
			want:   "a\nb\nc",
		},
		{
			name:   "truncates at UTF-8 rune boundary",
			in:     "abc€€", // 'a','b','c' = 3 bytes; '€' = 3 bytes each
			maxLen: 5,
			want:   "abc",
		},
		{
			name:   "truncates at exact multi-byte rune fit",
			in:     "abc€€",
			maxLen: 6,
			want:   "abc€",
		},
		{
			name:   "clamps oversized maxLen to MaxStringLen",
			in:     strings.Repeat("x", MaxStringLen+500),
			maxLen: MaxStringLen + 500,
			want:   strings.Repeat("x", MaxStringLen),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeString(tc.in, tc.maxLen)
			if got != tc.want {
				t.Fatalf("SanitizeString() = %q (len=%d), want %q (len=%d)", got, len(got), tc.want, len(tc.want))
			}
			if !utf8.ValidString(got) {
				t.Fatalf("SanitizeString() produced invalid UTF-8: %q", got)
			}
			if tc.maxLen > 0 && tc.maxLen <= MaxStringLen && len(got) > tc.maxLen {
				t.Fatalf("SanitizeString() exceeded maxLen %d: got %d", tc.maxLen, len(got))
			}
		})
	}
}

func TestSanitizeArtifactPath(t *testing.T) {
	validTests := []struct {
		name string
		in   string
		want string
	}{
		{name: "simple relative path", in: "src/app.go", want: "src/app.go"},
		{name: "leading dot-slash", in: "./.github/workflows/ci.yml", want: ".github/workflows/ci.yml"},
		{name: "windows backslashes", in: `infra\main.tf`, want: "infra/main.tf"},
		{name: "file URI scheme", in: "file://src/app.go", want: "src/app.go"},
		{name: "nested dot-slash", in: "././pkg/auth/token.go", want: "pkg/auth/token.go"},
	}

	for _, tc := range validTests {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			got, err := SanitizeArtifactPath(tc.in)
			if err != nil {
				t.Fatalf("SanitizeArtifactPath(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("SanitizeArtifactPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	hostileTests := []struct {
		name string
		in   string
	}{
		{name: "empty string", in: ""},
		{name: "dot only", in: "."},
		{name: "dot-slash only", in: "./"},
		{name: "parent traversal", in: "../secret.txt"},
		{name: "nested parent traversal", in: "a/../../etc/passwd"},
		{name: "windows parent traversal", in: `a\..\..\secret.txt`},
		{name: "absolute POSIX path", in: "/etc/passwd"},
		{name: "file URI absolute path", in: "file:///etc/passwd"},
		{name: "file URI empty", in: "file://"},
		{name: "Windows drive uppercase", in: `C:\Windows\System32`},
		{name: "Windows drive lowercase", in: "c:/users/secret"},
		{name: "URL-encoded dotdot", in: "%2e%2e/secret"},
		{name: "URL-encoded uppercase dotdot", in: "%2E%2E/secret"},
		{name: "URL-encoded forward slash", in: "a%2f..%2fsecret"},
		{name: "URL-encoded backslash", in: "a%5c..%5csecret"},
		{name: "https scheme", in: "https://evil.com/x.sarif"},
		{name: "s3 scheme", in: "s3://bucket/x.sarif"},
		{name: "null byte", in: "foo\x00bar"},
		{name: "newline injection", in: "foo\nbar.go"},
		{name: "exceeds MaxStringLen", in: strings.Repeat("a/", 2050) + "x.go"},
	}

	for _, tc := range hostileTests {
		t.Run("hostile_"+tc.name, func(t *testing.T) {
			got, err := SanitizeArtifactPath(tc.in)
			if !errors.Is(err, ErrPathTraversal) {
				t.Fatalf("SanitizeArtifactPath(%q) = (%q, %v), want ErrPathTraversal", tc.in, got, err)
			}
		})
	}
}
