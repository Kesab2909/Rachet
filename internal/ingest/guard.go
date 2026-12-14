package ingest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Kesab2909/ratchet/internal/model"
)

const (
	// DefaultMaxSARIFBytes is the default SARIF payload size ceiling (16 MiB).
	DefaultMaxSARIFBytes int64 = 16 * 1024 * 1024
	// HardMaxSARIFBytes is the non-overridable SARIF payload ceiling (64 MiB).
	HardMaxSARIFBytes int64 = 64 * 1024 * 1024
	// DefaultMaxResults is the default maximum number of findings per ingestion.
	DefaultMaxResults int = 25_000
	// HardMaxResults is the non-overridable maximum number of findings per ingestion.
	HardMaxResults int = 100_000
	// MaxYAMLBytes is the hard ceiling for YAML policy and waiver files (1 MiB).
	MaxYAMLBytes int64 = 1 * 1024 * 1024
	// MaxStringLen is the hard ceiling for sanitized string fields and paths (4,096 bytes).
	MaxStringLen int = 4096
)

var (
	ErrPayloadTooLarge     = errors.New("payload exceeds maximum allowed size")
	ErrResultLimitExceeded = errors.New("result count exceeds maximum allowed limit")
	ErrPathTraversal       = errors.New("unsafe or traversing artifact path")
	ErrInvalidLimitConfig  = errors.New("invalid ingestion limit configuration")
	ErrUnsupportedFormat   = errors.New("unsupported ingest format")
)

// ExitCodeForError maps ingestion errors to deterministic Ratchet exit codes.
func ExitCodeForError(err error) model.ExitCode {
	if err == nil {
		return model.ExitPass
	}
	if errors.Is(err, ErrInvalidLimitConfig) || errors.Is(err, ErrUnsupportedFormat) {
		return model.ExitConfigError
	}
	if errors.Is(err, ErrPayloadTooLarge) || errors.Is(err, ErrResultLimitExceeded) || errors.Is(err, ErrPathTraversal) {
		return model.ExitScannerError
	}
	return model.ExitScannerError
}

// Limits configures bounded ingestion ceilings.
type Limits struct {
	MaxSARIFBytes int64
	MaxResults    int
	MaxYAMLBytes  int64
	MaxStringLen  int
}

// DefaultLimits returns the default ingestion ceilings.
func DefaultLimits() Limits {
	return Limits{
		MaxSARIFBytes: DefaultMaxSARIFBytes,
		MaxResults:    DefaultMaxResults,
		MaxYAMLBytes:  MaxYAMLBytes,
		MaxStringLen:  MaxStringLen,
	}
}

// Validate enforces that all limits are positive and within hard non-overridable ceilings.
func (l Limits) Validate() error {
	if l.MaxSARIFBytes <= 0 || l.MaxSARIFBytes > HardMaxSARIFBytes {
		return fmt.Errorf("%w: max_sarif_bytes %d must be in (0, %d]", ErrInvalidLimitConfig, l.MaxSARIFBytes, HardMaxSARIFBytes)
	}
	if l.MaxResults <= 0 || l.MaxResults > HardMaxResults {
		return fmt.Errorf("%w: max_results %d must be in (0, %d]", ErrInvalidLimitConfig, l.MaxResults, HardMaxResults)
	}
	if l.MaxYAMLBytes <= 0 || l.MaxYAMLBytes > MaxYAMLBytes {
		return fmt.Errorf("%w: max_yaml_bytes %d must be in (0, %d]", ErrInvalidLimitConfig, l.MaxYAMLBytes, MaxYAMLBytes)
	}
	if l.MaxStringLen <= 0 || l.MaxStringLen > MaxStringLen {
		return fmt.Errorf("%w: max_string_len %d must be in (0, %d]", ErrInvalidLimitConfig, l.MaxStringLen, MaxStringLen)
	}
	return nil
}

// LimitsFromConfig constructs validated Limits from optional config overrides.
// Zero values select defaults; negative or over-ceiling values fail closed with ErrInvalidLimitConfig.
func LimitsFromConfig(maxSARIFMB int, maxResults int) (Limits, error) {
	l := DefaultLimits()

	if maxSARIFMB < 0 {
		return Limits{}, fmt.Errorf("%w: max_sarif_mb %d cannot be negative", ErrInvalidLimitConfig, maxSARIFMB)
	}
	if maxSARIFMB > 0 {
		const mib = 1024 * 1024
		if int64(maxSARIFMB) > HardMaxSARIFBytes/mib {
			return Limits{}, fmt.Errorf("%w: max_sarif_mb %d exceeds hard ceiling of %d MiB", ErrInvalidLimitConfig, maxSARIFMB, HardMaxSARIFBytes/mib)
		}
		l.MaxSARIFBytes = int64(maxSARIFMB) * mib
	}

	if maxResults < 0 {
		return Limits{}, fmt.Errorf("%w: max_results %d cannot be negative", ErrInvalidLimitConfig, maxResults)
	}
	if maxResults > 0 {
		l.MaxResults = maxResults
	}

	if err := l.Validate(); err != nil {
		return Limits{}, err
	}
	return l, nil
}

// ReadBounded reads at most maxBytes from r, failing closed with ErrPayloadTooLarge if exceeded.
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("bounded read: nil reader")
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("%w: maxBytes must be > 0, got %d", ErrInvalidLimitConfig, maxBytes)
	}

	lr := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: payload exceeds %d bytes", ErrPayloadTooLarge, maxBytes)
	}
	return data, nil
}

// ReadBoundedFile opens path, verifies it is a regular file, and reads at most maxBytes.
func ReadBoundedFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("%w: maxBytes must be > 0, got %d", ErrInvalidLimitConfig, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("bounded file read: %q is not a regular file", path)
	}
	return ReadBounded(f, maxBytes)
}

// ResultCounter enforces a hard cap on the number of ingested findings.
type ResultCounter struct {
	count int
	max   int
}

// NewResultCounter creates a ResultCounter bounded by max (must be in (0, HardMaxResults]).
func NewResultCounter(max int) (*ResultCounter, error) {
	if max <= 0 || max > HardMaxResults {
		return nil, fmt.Errorf("%w: max_results %d must be in (0, %d]", ErrInvalidLimitConfig, max, HardMaxResults)
	}
	return &ResultCounter{max: max}, nil
}

// Increment advances the counter by 1, failing with ErrResultLimitExceeded if max is exceeded.
func (c *ResultCounter) Increment() error {
	if c == nil {
		return fmt.Errorf("nil ResultCounter")
	}
	if c.count+1 > c.max {
		return fmt.Errorf("%w: result count exceeded %d", ErrResultLimitExceeded, c.max)
	}
	c.count++
	return nil
}

// Count returns the current number of counted results.
func (c *ResultCounter) Count() int {
	if c == nil {
		return 0
	}
	return c.count
}

// SanitizeString normalizes line endings (\r\n and \r -> \n), strips ASCII control characters
// except \n and \t, and truncates safely on UTF-8 rune boundaries to at most maxLen bytes.
func SanitizeString(s string, maxLen int) string {
	if maxLen <= 0 || maxLen > MaxStringLen {
		maxLen = MaxStringLen
	}

	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")

	var b strings.Builder
	if len(normalized) < maxLen {
		b.Grow(len(normalized))
	} else {
		b.Grow(maxLen)
	}

	for _, r := range normalized {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			continue
		}
		rLen := utf8.RuneLen(r)
		if b.Len()+rLen > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeArtifactPath normalizes a workspace-relative artifact path to POSIX form
// and fails closed with ErrPathTraversal on any traversal, scheme, drive, or control-char attack.
func SanitizeArtifactPath(rawURI string) (string, error) {
	if rawURI == "" {
		return "", fmt.Errorf("%w: empty artifact path", ErrPathTraversal)
	}
	if len(rawURI) > MaxStringLen {
		return "", fmt.Errorf("%w: artifact path exceeds %d bytes", ErrPathTraversal, MaxStringLen)
	}
	for _, r := range rawURI {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: artifact path contains control character", ErrPathTraversal)
		}
	}

	p := rawURI
	if idx := strings.Index(p, "://"); idx != -1 {
		scheme := strings.ToLower(p[:idx])
		if scheme != "file" {
			return "", fmt.Errorf("%w: unsupported URI scheme %q", ErrPathTraversal, scheme)
		}
		p = p[idx+3:]
		if p == "" {
			return "", fmt.Errorf("%w: empty path after file:// scheme", ErrPathTraversal)
		}
	}

	p = strings.ReplaceAll(p, `\`, "/")

	if strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: absolute path %q is forbidden", ErrPathTraversal, rawURI)
	}
	if len(p) >= 2 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' {
		return "", fmt.Errorf("%w: Windows drive prefix in %q is forbidden", ErrPathTraversal, rawURI)
	}

	lower := strings.ToLower(p)
	if strings.Contains(lower, "%2e%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", fmt.Errorf("%w: URL-encoded traversal sequence in %q", ErrPathTraversal, rawURI)
	}

	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}

	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: '..' traversal segment in %q", ErrPathTraversal, rawURI)
		}
	}

	cleaned := path.Clean(p)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: normalized path %q is not a valid relative file path", ErrPathTraversal, cleaned)
	}

	if !filepath.IsLocal(filepath.FromSlash(cleaned)) {
		return "", fmt.Errorf("%w: path %q is not local to workspace root", ErrPathTraversal, cleaned)
	}

	return cleaned, nil
}
