package buildinfo

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
)

const (
	defaultVersion   = "1.0.0-dev"
	defaultCommit    = "unknown"
	defaultBuildDate = "1970-01-01T00:00:00Z"
)

// Build metadata injected at link time via -ldflags.
var (
	Version   = defaultVersion
	Commit    = defaultCommit
	BuildDate = defaultBuildDate
)

// Info holds sanitized build and runtime metadata for the ratchet binary.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// Current returns the sanitized, trimmed build metadata for the running binary.
func Current() Info {
	return Info{
		Version:   sanitizeOrDefault(Version, defaultVersion),
		Commit:    sanitizeOrDefault(Commit, defaultCommit),
		BuildDate: sanitizeOrDefault(BuildDate, defaultBuildDate),
		GoVersion: sanitize(runtime.Version()),
		OS:        sanitize(runtime.GOOS),
		Arch:      sanitize(runtime.GOARCH),
	}
}

// String returns a deterministic, human-readable representation of Info.
func (i Info) String() string {
	return fmt.Sprintf(
		"ratchet %s (commit=%s, built=%s, go=%s, platform=%s/%s)",
		i.Version,
		i.Commit,
		i.BuildDate,
		i.GoVersion,
		i.OS,
		i.Arch,
	)
}

// JSON encodes Info as deterministic JSON with fixed field ordering.
func (i Info) JSON() ([]byte, error) {
	return json.Marshal(i)
}

func sanitizeOrDefault(raw, fallback string) string {
	cleaned := sanitize(raw)
	if cleaned == "" {
		return fallback
	}
	return cleaned
}

// sanitize strips ASCII control characters (including \r, \n, \x00) and trims surrounding whitespace.
func sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
