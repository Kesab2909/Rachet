package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProofHarnessS1ToS7StructureAndFailClosedAssertions(t *testing.T) {
	root := findRepoRoot(t)
	proofPath := filepath.Join(root, "proof", "run_proof.sh")

	raw, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read proof/run_proof.sh: %v", err)
	}
	content := string(raw)

	if strings.Contains(content, "\r\n") {
		t.Fatal("proof/run_proof.sh must use LF line endings, found CRLF")
	}
	if !strings.Contains(content, "set -euo pipefail") {
		t.Fatal("proof/run_proof.sh must enforce set -euo pipefail")
	}

	requiredStages := []string{
		"pass_stage L01",
		"pass_stage L02",
		"pass_stage L03",
		"pass_stage L04",
		"pass_stage L05",
		"pass_stage L06",
		"pass_stage L07",
		"Stage Summary (ID | Exit | DecisionHash | Duration | Description):",
	}
	for _, req := range requiredStages {
		if !strings.Contains(content, req) {
			t.Fatalf("proof/run_proof.sh missing required Lab S1-S7 element %q", req)
		}
	}

	if runtime.GOOS == "windows" {
		t.Skip("bash syntax and POSIX assertion helper tests execute in WSL/Linux")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available on PATH")
	}

	syntaxCmd := exec.Command(bashPath, "-n", proofPath)
	if out, err := syntaxCmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n proof/run_proof.sh failed: %v\n%s", err, string(out))
	}

	tmpJSON := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(tmpJSON, []byte(`{"exit_code":1,"verdict":"block"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Table-driven negative tests verifying proof assertion helpers fail closed.
	failCases := []struct {
		name       string
		bashScript string
		wantSubstr string
	}{
		{
			name: "wrong_exit_code_fails_closed",
			bashScript: `set -euo pipefail
fail_stage() { printf '[FAIL] %-4s %s\n' "$1" "$2" >&2; exit 1; }
run_expect_code() {
  local expected="$1" id="$2"; shift 2
  set +e; "$@"; local rc=$?; set -e
  if [[ "$rc" -ne "$expected" ]]; then fail_stage "$id" "command exited ${rc}, expected ${expected}"; fi
}
run_expect_code 0 L02 false`,
			wantSubstr: "[FAIL] L02",
		},
		{
			name: "tampered_json_assertion_fails_closed",
			bashScript: `set -euo pipefail
fail_stage() { printf '[FAIL] %-4s %s\n' "$1" "$2" >&2; exit 1; }
assert_json() {
  local id="$1" file="$2" expr="$3"
  if ! python3 - "$file" "$expr" <<'PY'
import json, sys
with open(sys.argv[1], 'r', encoding='utf-8') as f: d = json.load(f)
if not eval(sys.argv[2], {"__builtins__": {}}, {"d": d, "len": len}): sys.exit(1)
PY
  then fail_stage "$id" "JSON assertion failed"; fi
}
assert_json L05 "` + tmpJSON + `" 'd["exit_code"] == 0'`,
			wantSubstr: "[FAIL] L05",
		},
		{
			name: "mismatched_equality_fails_closed",
			bashScript: `set -euo pipefail
fail_stage() { printf '[FAIL] %-4s %s\n' "$1" "$2" >&2; exit 1; }
assert_eq() { if [[ "$2" != "$3" ]]; then fail_stage "$1" "mismatch"; fi; }
assert_eq L07 "abc" "def" "hash"`,
			wantSubstr: "[FAIL] L07",
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bashPath, "-c", tc.bashScript)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err == nil {
				t.Fatalf("expected non-zero exit code for %s, got 0", tc.name)
			}
			if !strings.Contains(stderr.String(), tc.wantSubstr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantSubstr)
			}
		})
	}
}
