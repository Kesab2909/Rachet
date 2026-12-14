package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestProofHarness18Stages(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("proof/run_proof.sh requires POSIX bash (executed via WSL/Linux)")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available on PATH")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available on PATH")
	}

	root := findRepoRoot(t)
	binPath := filepath.Join(t.TempDir(), "ratchet")

	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, "./cmd/ratchet")
	buildCmd.Dir = root
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	proofCmd := exec.Command("bash", filepath.Join(root, "proof", "run_proof.sh"))
	proofCmd.Dir = root
	proofCmd.Env = append(proofCmd.Environ(), "RATCHET_BIN="+binPath)
	out, err := proofCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("proof/run_proof.sh failed: %v\n%s", err, string(out))
	}
	t.Logf("\n%s", string(out))
}
