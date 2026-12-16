package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBenchmarkScriptValidationAndExecution(t *testing.T) {
	root := findRepoRoot(t)
	benchPath := filepath.Join(root, "proof", "benchmark.sh")

	raw, err := os.ReadFile(benchPath)
	if err != nil {
		t.Fatalf("read proof/benchmark.sh: %v", err)
	}
	content := string(raw)

	if strings.Contains(content, "\r\n") {
		t.Fatal("proof/benchmark.sh must use LF line endings, found CRLF")
	}
	if !strings.Contains(content, "set -euo pipefail") {
		t.Fatal("proof/benchmark.sh must enforce set -euo pipefail")
	}

	if runtime.GOOS == "windows" {
		t.Skip("proof/benchmark.sh requires POSIX bash (executed via WSL/Linux)")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available on PATH")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available on PATH")
	}

	syntaxCmd := exec.Command(bashPath, "-n", benchPath)
	if out, err := syntaxCmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n proof/benchmark.sh failed: %v\n%s", err, string(out))
	}

	// Build a temporary ratchet binary so the benchmark test is self-contained.
	binPath := filepath.Join(t.TempDir(), "ratchet")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, "./cmd/ratchet")
	buildCmd.Dir = root
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	invalidCases := []struct {
		name    string
		runsEnv string
		args    []string
	}{
		{name: "zero_runs", runsEnv: "0"},
		{name: "negative_runs", runsEnv: "-5"},
		{name: "non_numeric_runs", runsEnv: "abc"},
		{name: "command_injection_runs", runsEnv: "10; rm -rf /"},
		{name: "excessive_runs", runsEnv: "1001"},
		{name: "path_traversal_out", runsEnv: "3", args: []string{"--out", "../evil.json"}},
		{name: "unknown_flag", runsEnv: "3", args: []string{"--bogus"}},
	}

	for _, tc := range invalidCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			cmd := exec.Command(bashPath, append([]string{benchPath}, tc.args...)...)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "BENCHMARK_RUNS="+tc.runsEnv, "RATCHET_BIN="+binPath)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err == nil {
				t.Fatalf("expected non-zero exit for %s, got 0", tc.name)
			}
		})
	}

	t.Run("execute_3_runs_produces_valid_stats", func(t *testing.T) {
		outJSON := filepath.Join(t.TempDir(), "benchmark-results.json")
		cmd := exec.Command(bashPath, benchPath, "--out", outJSON)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "BENCHMARK_RUNS=3", "RATCHET_BIN="+binPath)

		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("benchmark.sh failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
		}

		if !strings.Contains(stdout.String(), "| Component | Min (ms) | Median (ms) | p95 (ms) | Max (ms) |") {
			t.Fatalf("expected Markdown summary table on stdout, got:\n%s", stdout.String())
		}

		jsonRaw, err := os.ReadFile(outJSON)
		if err != nil {
			t.Fatalf("read benchmark output JSON: %v", err)
		}

		type metricStats struct {
			MinMS    float64 `json:"min_ms"`
			MedianMS float64 `json:"median_ms"`
			P95MS    float64 `json:"p95_ms"`
			MaxMS    float64 `json:"max_ms"`
		}
		var parsed struct {
			Runs                     int                    `json:"runs"`
			WarmupRunsExcluded       int                    `json:"warmup_runs_excluded"`
			RatchetOverheadMedianPct float64                `json:"ratchet_overhead_median_pct"`
			Samples                  []any                  `json:"samples"`
			Summary                  map[string]metricStats `json:"summary"`
		}
		if err := json.Unmarshal(jsonRaw, &parsed); err != nil {
			t.Fatalf("unmarshal benchmark JSON: %v", err)
		}
		if parsed.Runs != 3 || parsed.WarmupRunsExcluded != 1 || len(parsed.Samples) != 3 {
			t.Fatalf("unexpected run metadata: %+v", parsed)
		}
		if parsed.RatchetOverheadMedianPct <= 0 || parsed.RatchetOverheadMedianPct > 100 {
			t.Fatalf("unexpected overhead pct: %v", parsed.RatchetOverheadMedianPct)
		}
		for _, key := range []string{"upstream_scanner_ms", "ratchet_check_ms", "total_ms"} {
			st, ok := parsed.Summary[key]
			if !ok {
				t.Fatalf("missing summary key %q", key)
			}
			if st.MinMS <= 0 || st.MinMS > st.MedianMS || st.MedianMS > st.P95MS || st.P95MS > st.MaxMS {
				t.Fatalf("invalid percentile ordering for %s: %+v", key, st)
			}
		}
	})
}
