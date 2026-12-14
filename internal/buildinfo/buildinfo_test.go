package buildinfo

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestCurrent(t *testing.T) {
	origVersion := Version
	origCommit := Commit
	origBuildDate := BuildDate
	t.Cleanup(func() {
		Version = origVersion
		Commit = origCommit
		BuildDate = origBuildDate
	})

	tests := []struct {
		name      string
		version   string
		commit    string
		buildDate string
		want      Info
	}{
		{
			name:      "default values",
			version:   defaultVersion,
			commit:    defaultCommit,
			buildDate: defaultBuildDate,
			want: Info{
				Version:   "1.0.0-dev",
				Commit:    "unknown",
				BuildDate: "1970-01-01T00:00:00Z",
				GoVersion: runtime.Version(),
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
			},
		},
		{
			name:      "custom ldflag values",
			version:   "1.2.3",
			commit:    "abc1234",
			buildDate: "2026-01-15T12:30:00Z",
			want: Info{
				Version:   "1.2.3",
				Commit:    "abc1234",
				BuildDate: "2026-01-15T12:30:00Z",
				GoVersion: runtime.Version(),
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
			},
		},
		{
			name:      "control character sanitization and trimming",
			version:   "  1.4.0\r\n\x00\t  ",
			commit:    "\x00dead\nbeef\r",
			buildDate: "\x1b2026-02-01T00:00:00Z\x7f\n",
			want: Info{
				Version:   "1.4.0",
				Commit:    "deadbeef",
				BuildDate: "2026-02-01T00:00:00Z",
				GoVersion: runtime.Version(),
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
			},
		},
		{
			name:      "empty or control-only values fall back to defaults",
			version:   "\r\n\x00   ",
			commit:    "",
			buildDate: "\t\n\x00",
			want: Info{
				Version:   "1.0.0-dev",
				Commit:    "unknown",
				BuildDate: "1970-01-01T00:00:00Z",
				GoVersion: runtime.Version(),
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			Version = tc.version
			Commit = tc.commit
			BuildDate = tc.buildDate

			got := Current()
			if got != tc.want {
				t.Fatalf("Current() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestInfoStringAndJSON(t *testing.T) {
	info := Info{
		Version:   "1.0.0",
		Commit:    "a1b2c3d",
		BuildDate: "2026-03-01T10:00:00Z",
		GoVersion: "go1.22.10",
		OS:        "linux",
		Arch:      "amd64",
	}

	wantStr := "ratchet 1.0.0 (commit=a1b2c3d, built=2026-03-01T10:00:00Z, go=go1.22.10, platform=linux/amd64)"
	if gotStr := info.String(); gotStr != wantStr {
		t.Fatalf("String() = %q, want %q", gotStr, wantStr)
	}

	raw, err := info.JSON()
	if err != nil {
		t.Fatalf("JSON() unexpected error: %v", err)
	}

	wantJSON := `{"version":"1.0.0","commit":"a1b2c3d","build_date":"2026-03-01T10:00:00Z","go_version":"go1.22.10","os":"linux","arch":"amd64"}`
	if string(raw) != wantJSON {
		t.Fatalf("JSON() = %s, want %s", string(raw), wantJSON)
	}

	var decoded Info
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() unexpected error: %v", err)
	}
	if decoded != info {
		t.Fatalf("JSON round-trip = %+v, want %+v", decoded, info)
	}

	// Verify deterministic key ordering across repeated calls.
	raw2, err := info.JSON()
	if err != nil {
		t.Fatalf("second JSON() unexpected error: %v", err)
	}
	if string(raw2) != string(raw) {
		t.Fatalf("JSON() not deterministic: %s vs %s", string(raw), string(raw2))
	}
	if !strings.HasPrefix(string(raw), `{"version":`) {
		t.Fatalf("JSON() unexpected key order: %s", string(raw))
	}
}
