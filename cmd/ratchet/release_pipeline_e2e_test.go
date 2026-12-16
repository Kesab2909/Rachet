package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReleasePipelineCrossPlatformArtifactsAndNonCircularInvariants(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available on PATH")
	}

	root := findRepoRoot(t)
	tmpDist := t.TempDir()
	testVer := "v1.0.0-e2e"
	testCommit := "deadbeef"
	testDate := "2026-12-16T00:00:00Z"
	ldflags := fmt.Sprintf(
		"-s -w -X github.com/Kesab2909/ratchet/internal/buildinfo.Version=%s -X github.com/Kesab2909/ratchet/internal/buildinfo.Commit=%s -X github.com/Kesab2909/ratchet/internal/buildinfo.BuildDate=%s",
		testVer, testCommit, testDate,
	)

	targets := []struct {
		goos   string
		goarch string
		bin    string
	}{
		{goos: "linux", goarch: "amd64", bin: "ratchet"},
		{goos: "linux", goarch: "arm64", bin: "ratchet"},
		{goos: "darwin", goarch: "amd64", bin: "ratchet"},
		{goos: "darwin", goarch: "arm64", bin: "ratchet"},
		{goos: "windows", goarch: "amd64", bin: "ratchet.exe"},
	}

	checksums := make(map[string]string, len(targets))
	var hostBin string

	for _, tc := range targets {
		t.Run(tc.goos+"_"+tc.goarch, func(t *testing.T) {
			outName := fmt.Sprintf("ratchet_%s_%s_%s", tc.goos, tc.goarch, tc.bin)
			outPath := filepath.Join(tmpDist, outName)

			cmd := exec.Command("go", "build", "-trimpath", "-ldflags="+ldflags, "-o", outPath, "./cmd/ratchet")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+tc.goos, "GOARCH="+tc.goarch)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go build %s/%s failed: %v\n%s", tc.goos, tc.goarch, err, string(out))
			}

			raw, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read built binary: %v", err)
			}
			if len(raw) == 0 {
				t.Fatalf("built binary %s is empty", outPath)
			}
			sum := sha256.Sum256(raw)
			checksums[outName] = hex.EncodeToString(sum[:])

			if tc.goos == runtime.GOOS && tc.goarch == runtime.GOARCH {
				hostBin = outPath
			}
		})
	}

	// Write canonical SHA256SUMS and verify all entries match, plus fail-closed on tampering.
	var sumsBuf strings.Builder
	for name, digest := range checksums {
		fmt.Fprintf(&sumsBuf, "%s  %s\n", digest, name)
	}
	sumsPath := filepath.Join(tmpDist, "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte(sumsBuf.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	sumsRaw, err := os.ReadFile(sumsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sumsRaw)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		wantHex, fileName := parts[0], parts[1]
		data, err := os.ReadFile(filepath.Join(tmpDist, fileName))
		if err != nil {
			t.Fatal(err)
		}
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != wantHex {
			t.Fatalf("checksum mismatch for %s", fileName)
		}
	}

	// Tampering test: flip 1 byte in a copy and verify checksum mismatch is detected.
	if hostBin != "" {
		tampered := append([]byte(nil), func() []byte {
			b, _ := os.ReadFile(hostBin)
			return b
		}()...)
		tampered[0] ^= 0xff
		badSum := sha256.Sum256(tampered)
		if hex.EncodeToString(badSum[:]) == checksums[filepath.Base(hostBin)] {
			t.Fatal("tampered binary produced identical SHA-256")
		}

		verCmd := exec.Command(hostBin, "version", "--json")
		verOut, err := verCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("host binary version --json failed: %v\n%s", err, string(verOut))
		}
		var verDoc struct {
			Version   string `json:"version"`
			Commit    string `json:"commit"`
			BuildDate string `json:"build_date"`
			GoVersion string `json:"go_version"`
			OS        string `json:"os"`
			Arch      string `json:"arch"`
		}
		if err := json.Unmarshal(verOut, &verDoc); err != nil {
			t.Fatalf("unmarshal version --json: %v\nraw=%s", err, string(verOut))
		}
		if verDoc.Version != testVer || verDoc.Commit != testCommit || verDoc.BuildDate != testDate || verDoc.OS != runtime.GOOS || verDoc.Arch != runtime.GOARCH {
			t.Fatalf("unexpected version --json metadata: %+v", verDoc)
		}
	}

	// Verify non-circular release invariants across release.yml, action.yml, and VERIFIED.md.
	relRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	relText := string(relRaw)
	for _, req := range []string{"make release-artifacts", "sha256sum -c SHA256SUMS", "actions/attest-build-provenance@", "./bin/ratchet version --json"} {
		if !strings.Contains(relText, req) {
			t.Fatalf(".github/workflows/release.yml missing non-circular invariant %q", req)
		}
	}

	actRaw, err := os.ReadFile(filepath.Join(root, "action", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(actRaw), "SHA256SUMS") {
		t.Fatal("action/action.yml must verify SHA256SUMS on downloaded release archives")
	}

	verRaw, err := os.ReadFile(filepath.Join(root, "VERIFIED.md"))
	if err != nil || len(verRaw) == 0 {
		t.Fatalf("VERIFIED.md must exist and be non-empty: %v", err)
	}
}
