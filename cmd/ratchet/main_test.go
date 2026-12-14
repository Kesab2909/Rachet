package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"gopkg.in/yaml.v3"
)

func TestRunCLI(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		wantCode      int
		wantStdoutSub []string
		wantStderrSub []string
		wantEmptyOut  bool
		wantEmptyErr  bool
		validateJSON  bool
	}{
		{
			name:          "version subcommand",
			args:          []string{"version"},
			wantCode:      exitOK,
			wantStdoutSub: []string{"ratchet ", "commit=", "built=", "go=", "platform="},
			wantEmptyErr:  true,
		},
		{
			name:          "version flag",
			args:          []string{"--version"},
			wantCode:      exitOK,
			wantStdoutSub: []string{"ratchet ", "commit="},
			wantEmptyErr:  true,
		},
		{
			name:          "version json",
			args:          []string{"version", "--json"},
			wantCode:      exitOK,
			wantStdoutSub: []string{`"version":`, `"commit":`, `"build_date":`, `"go_version":`, `"os":`, `"arch":`},
			wantEmptyErr:  true,
			validateJSON:  true,
		},
		{
			name:         "help subcommand lists all canonical subcommands",
			args:         []string{"help"},
			wantCode:     exitOK,
			wantEmptyErr: true,
			wantStdoutSub: []string{
				"check", "baseline", "tighten", "rebase", "migrate",
				"evidence", "explain", "doctor",
			},
		},
		{
			name:          "help long flag",
			args:          []string{"--help"},
			wantCode:      exitOK,
			wantEmptyErr:  true,
			wantStdoutSub: []string{"Usage:", "Subcommands:", "check", "doctor"},
		},
		{
			name:          "help short flag",
			args:          []string{"-h"},
			wantCode:      exitOK,
			wantEmptyErr:  true,
			wantStdoutSub: []string{"Usage:", "Subcommands:", "check", "doctor"},
		},
		{
			name:          "empty args",
			args:          nil,
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"missing subcommand"},
		},
		{
			name:          "unknown subcommand",
			args:          []string{"nonexistent"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unknown subcommand", "nonexistent"},
		},
		{
			name:          "malformed long flag",
			args:          []string{"--unknown-flag"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unknown or malformed flag", "--unknown-flag"},
		},
		{
			name:          "malformed short flag",
			args:          []string{"-x"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unknown or malformed flag", "-x"},
		},
		{
			name:          "bare double dash",
			args:          []string{"--"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unknown or malformed flag"},
		},
		{
			name:          "trailing unexpected arg on version",
			args:          []string{"version", "extra"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unexpected argument", "extra"},
		},
		{
			name:          "unknown flag on version",
			args:          []string{"--version", "--bad"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unknown flag", "--bad"},
		},
		{
			name:          "duplicate json flag on version",
			args:          []string{"version", "--json", "--json"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"duplicate --json"},
		},
		{
			name:          "trailing unexpected arg on help",
			args:          []string{"help", "extra"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unexpected argument", "extra"},
		},
		{
			name:          "trailing unexpected arg on --help",
			args:          []string{"--help", "check"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"unexpected argument", "check"},
		},
		{
			name:          "control character newline injection in args",
			args:          []string{"check\nevil"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"forbidden control character"},
		},
		{
			name:          "control character carriage return injection in args",
			args:          []string{"version", "\r"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"forbidden control character"},
		},
		{
			name:          "control character NUL byte injection in args",
			args:          []string{"help\x00"},
			wantCode:      exitFailGate,
			wantEmptyOut:  true,
			wantStderrSub: []string{"forbidden control character"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			gotCode := run(tc.args, &stdout, &stderr)
			if gotCode != tc.wantCode {
				t.Fatalf("run(%v) code = %d, want %d (stdout=%q stderr=%q)", tc.args, gotCode, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantEmptyOut && stdout.Len() != 0 {
				t.Fatalf("expected empty stdout, got %q", stdout.String())
			}
			if tc.wantEmptyErr && stderr.Len() != 0 {
				t.Fatalf("expected empty stderr, got %q", stderr.String())
			}
			for _, sub := range tc.wantStdoutSub {
				if !strings.Contains(stdout.String(), sub) {
					t.Fatalf("stdout %q missing expected substring %q", stdout.String(), sub)
				}
			}
			for _, sub := range tc.wantStderrSub {
				if !strings.Contains(stderr.String(), sub) {
					t.Fatalf("stderr %q missing expected substring %q", stderr.String(), sub)
				}
			}
			if tc.validateJSON {
				var info buildinfo.Info
				if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
					t.Fatalf("stdout is not valid JSON: %v (raw=%q)", err, stdout.String())
				}
				if info.Version == "" || info.OS == "" || info.Arch == "" {
					t.Fatalf("decoded Info missing required fields: %+v", info)
				}
			}
		})
	}
}

func TestCanonicalSubcommandsAllLive(t *testing.T) {
	expected := []string{
		"check", "baseline", "tighten", "rebase",
		"migrate", "evidence", "explain", "doctor",
	}

	if len(canonicalSubcommands) != len(expected) {
		t.Fatalf("canonicalSubcommands count = %d, want %d", len(canonicalSubcommands), len(expected))
	}

	for _, name := range expected {
		if _, ok := subcommandRegistry[name]; !ok {
			t.Fatalf("subcommand %q missing from subcommandRegistry", name)
		}
		t.Run(name+" --help", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{name, "--help"}, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("run([%q, --help]) code = %d, want 0 (stderr=%q)", name, code, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Fatalf("expected non-empty help output for %q", name)
			}
		})
	}
}

func TestRepoLayoutAndDependencyGuard(t *testing.T) {
	repoRoot := findRepoRoot(t)

	requiredFiles := []string{
		"go.mod",
		"go.sum",
		"Makefile",
		"LICENSE",
		"SECURITY.md",
		".gitignore",
		"cmd/ratchet/main.go",
		"cmd/ratchet/main_test.go",
		"internal/buildinfo/buildinfo.go",
		"internal/buildinfo/buildinfo_test.go",
	}

	for _, rel := range requiredFiles {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		info, err := os.Stat(full)
		if err != nil {
			t.Fatalf("required repository file %q missing: %v", rel, err)
		}
		if info.IsDir() {
			t.Fatalf("required repository path %q is a directory, expected file", rel)
		}
	}

	modBytes, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("failed to read go.mod: %v", err)
	}

	lines := strings.Split(string(modBytes), "\n")
	var foundModule bool
	var inRequireBlock bool
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "module ") {
			modPath := strings.TrimSpace(strings.TrimPrefix(line, "module "))
			if modPath != "github.com/Kesab2909/ratchet" {
				t.Fatalf("unexpected module path %q", modPath)
			}
			foundModule = true
			continue
		}
		if line == "require (" {
			inRequireBlock = true
			continue
		}
		if line == ")" && inRequireBlock {
			inRequireBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") || inRequireBlock {
			depLine := strings.TrimSpace(strings.TrimPrefix(line, "require "))
			fields := strings.Fields(depLine)
			if len(fields) < 2 {
				t.Fatalf("malformed require line in go.mod: %q", rawLine)
			}
			if fields[0] != "gopkg.in/yaml.v3" && !strings.HasPrefix(fields[0], "github.com/aws/") {
				t.Fatalf("unauthorized external dependency in go.mod: %q", fields[0])
			}
		}
	}
	if !foundModule {
		t.Fatal("go.mod missing module directive")
	}

	// Verify gopkg.in/yaml.v3 is operational.
	var parsed map[string]string
	if err := yaml.Unmarshal([]byte("gate: ratchet\n"), &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	if parsed["gate"] != "ratchet" {
		t.Fatalf("unexpected yaml parse result: %+v", parsed)
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() failed: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod in parent directories")
		}
		dir = parent
	}
}
