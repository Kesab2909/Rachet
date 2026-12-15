package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

type labManifest struct {
	SchemaVersion string        `json:"schema_version"`
	Repositories  []labRepoSpec `json:"repositories"`
}

type labRepoSpec struct {
	Name                  string            `json:"name"`
	Path                  string            `json:"path"`
	PolicyPath            string            `json:"policy_path"`
	BaselinePath          string            `json:"baseline_path"`
	ExpectedEntryCount    int               `json:"expected_entry_count"`
	ExpectedIntegrityHash string            `json:"expected_integrity_hash"`
	Tools                 []string          `json:"tools"`
	SARIFInputs           map[string]string `json:"sarif_inputs"`
	SyntheticSecretTokens []string          `json:"synthetic_secret_tokens"`
}

func TestLabSeededReposDeterministicAndFailClosed(t *testing.T) {
	root := findRepoRoot(t)
	manifestRaw, err := os.ReadFile(filepath.Join(root, "lab", "repos", "manifest.json"))
	if err != nil {
		t.Fatalf("read lab/repos/manifest.json: %v", err)
	}

	var manifest labManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}
	if len(manifest.Repositories) == 0 {
		t.Fatal("manifest.json must list at least one seeded repository")
	}

	copyDir := func(t *testing.T, src, dst string) {
		t.Helper()
		err := filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(src, path)
			if err != nil {
				return err
			}
			target := filepath.Join(dst, rel)
			if d.IsDir() {
				return os.MkdirAll(target, 0o755)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, 0o644)
		})
		if err != nil {
			t.Fatalf("copyDir(%s -> %s): %v", src, dst, err)
		}
	}

	initGitRepo := func(t *testing.T, dir string) {
		t.Helper()
		runGit := func(args ...string) {
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Ratchet Lab",
				"GIT_AUTHOR_EMAIL=lab@ratchet.local",
				"GIT_COMMITTER_NAME=Ratchet Lab",
				"GIT_COMMITTER_EMAIL=lab@ratchet.local",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
		}
		runGit("init", "-b", "main")
		runGit("add", ".")
		runGit("commit", "-m", "seed brownfield legacy state")
		runGit("update-ref", "refs/remotes/origin/main", "HEAD")
	}

	for _, spec := range manifest.Repositories {
		t.Run(spec.Name, func(t *testing.T) {
			repoSrc := filepath.Join(root, filepath.FromSlash(spec.Path))

			if _, err := policy.ReadPolicyFile(filepath.Join(repoSrc, filepath.FromSlash(spec.PolicyPath))); err != nil {
				t.Fatalf("ReadPolicyFile: %v", err)
			}
			bf, err := baseline.ReadBaselineFile(filepath.Join(repoSrc, filepath.FromSlash(spec.BaselinePath)), 0)
			if err != nil {
				t.Fatalf("ReadBaselineFile: %v", err)
			}
			if bf.EntryCount != spec.ExpectedEntryCount {
				t.Fatalf("baseline entry_count = %d, want %d", bf.EntryCount, spec.ExpectedEntryCount)
			}
			if bf.IntegrityHash != spec.ExpectedIntegrityHash {
				t.Fatalf("baseline integrity_hash = %q, want %q", bf.IntegrityHash, spec.ExpectedIntegrityHash)
			}

			for _, entry := range bf.Entries {
				if strings.HasPrefix(entry.Anchor, "ordinal:") {
					t.Fatalf("entry %q fell back to ordinal anchor %q", entry.PrimaryKey, entry.Anchor)
				}
			}

			baseBytes, err := os.ReadFile(filepath.Join(repoSrc, filepath.FromSlash(spec.BaselinePath)))
			if err != nil {
				t.Fatalf("read baseline.json: %v", err)
			}
			for _, sec := range spec.SyntheticSecretTokens {
				if strings.Contains(string(baseBytes), sec) {
					t.Fatalf("plaintext secret %q leaked into baseline.json", sec)
				}
			}

			for tool, relSARIF := range spec.SARIFInputs {
				sarifPath := filepath.Join(repoSrc, filepath.FromSlash(relSARIF))
				res, err := ingest.ParseSARIFFile(sarifPath, ingest.ParseOptions{
					ToolOverride: tool,
					RepoRoot:     repoSrc,
					Limits:       ingest.DefaultLimits(),
				})
				if err != nil {
					t.Fatalf("IngestSARIFFile(%s): %v", tool, err)
				}
				if len(res.Findings) == 0 {
					t.Fatalf("IngestSARIFFile(%s) returned 0 findings", tool)
				}
			}

			workDir := t.TempDir()
			copyDir(t, repoSrc, workDir)
			initGitRepo(t, workDir)

			origWD, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(workDir); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chdir(origWD) })

			// Verify check --local --target main produces identical decision_hash and redacts secrets.
			checkArgs := []string{"--local", "--target", "main", "--json"}
			for tool, relSARIF := range spec.SARIFInputs {
				checkArgs = append(checkArgs, "--input", tool+"="+relSARIF)
			}
			var decisionHashes []string
			for runIdx := 0; runIdx < 2; runIdx++ {
				var out, errBuf bytes.Buffer
				code := runCheck(checkArgs, &out, &errBuf)
				if code != model.ExitPass {
					t.Fatalf("runCheck[%d] exit=%d stdout=%s stderr=%s", runIdx, code, out.String(), errBuf.String())
				}
				for _, sec := range spec.SyntheticSecretTokens {
					if strings.Contains(out.String(), sec) {
						t.Fatalf("plaintext secret %q leaked into check receipt JSON", sec)
					}
				}
				var receipt struct {
					ExitCode     int    `json:"exit_code"`
					Verdict      string `json:"verdict"`
					DecisionHash string `json:"decision_hash"`
				}
				if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
					t.Fatalf("unmarshal check receipt[%d]: %v\nraw=%s", runIdx, err, out.String())
				}
				if receipt.Verdict != "pass" || receipt.DecisionHash == "" {
					t.Fatalf("unexpected receipt[%d]: %+v", runIdx, receipt)
				}
				decisionHashes = append(decisionHashes, receipt.DecisionHash)
			}
			if decisionHashes[0] != decisionHashes[1] {
				t.Fatalf("decision_hash drifted across consecutive runs: %q vs %q", decisionHashes[0], decisionHashes[1])
			}

			// Verify baseline init reproduces identical structural PrimaryKeys and DetailHashes.
			initArgs := []string{"init", "--out", spec.BaselinePath, "--force"}
			for tool, relSARIF := range spec.SARIFInputs {
				initArgs = append(initArgs, "--input", tool+"="+relSARIF)
			}
			var initOut, initErr bytes.Buffer
			if code := runBaseline(initArgs, &initOut, &initErr); code != model.ExitPass {
				t.Fatalf("runBaseline exit=%d stderr=%s", code, initErr.String())
			}
			genBF, err := baseline.ReadBaselineFile(filepath.Join(workDir, filepath.FromSlash(spec.BaselinePath)), 0)
			if err != nil {
				t.Fatalf("ReadBaselineFile after init: %v", err)
			}
			if genBF.EntryCount != bf.EntryCount {
				t.Fatalf("generated entry_count = %d, want %d", genBF.EntryCount, bf.EntryCount)
			}
			for i := range bf.Entries {
				if genBF.Entries[i].PrimaryKey != bf.Entries[i].PrimaryKey || genBF.Entries[i].DetailHash != bf.Entries[i].DetailHash {
					t.Fatalf("entry[%d] mismatch: got (%s, %s), want (%s, %s)",
						i, genBF.Entries[i].PrimaryKey, genBF.Entries[i].DetailHash, bf.Entries[i].PrimaryKey, bf.Entries[i].DetailHash)
				}
			}

			// Negative test 1: Corrupted SARIF payload fails closed with ExitScannerError (3).
			t.Run("corrupted_sarif_exit_3", func(t *testing.T) {
				badSARIF := filepath.Join(workDir, "artifacts", "bad.sarif")
				if err := os.WriteFile(badSARIF, []byte("{not-valid-sarif"), 0o644); err != nil {
					t.Fatal(err)
				}
				args := []string{"--local", "--target", "main", "--input", "zizmor=artifacts/bad.sarif"}
				for tool, relSARIF := range spec.SARIFInputs {
					if tool == "zizmor" {
						continue
					}
					args = append(args, "--input", tool+"="+relSARIF)
				}
				var out, errBuf bytes.Buffer
				if code := runCheck(args, &out, &errBuf); code != model.ExitScannerError {
					t.Fatalf("corrupted SARIF exit = %d, want %d (stderr=%s)", code, model.ExitScannerError, errBuf.String())
				}
			})

			// Negative test 2: Tampered baseline entry on target fails closed with ExitIntegrityFail (2).
			t.Run("tampered_baseline_exit_2", func(t *testing.T) {
				bPath := filepath.Join(workDir, filepath.FromSlash(spec.BaselinePath))
				tampered := strings.Replace(string(baseBytes), `"count": 1`, `"count": 99`, 1)
				if err := os.WriteFile(bPath, []byte(tampered), 0o644); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command("git", "add", spec.BaselinePath)
				cmd.Dir = workDir
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git add failed: %v\n%s", err, string(out))
				}
				cmd = exec.Command("git", "commit", "-m", "tamper baseline")
				cmd.Dir = workDir
				cmd.Env = append(os.Environ(),
					"GIT_AUTHOR_NAME=Ratchet Lab",
					"GIT_AUTHOR_EMAIL=lab@ratchet.local",
					"GIT_COMMITTER_NAME=Ratchet Lab",
					"GIT_COMMITTER_EMAIL=lab@ratchet.local",
				)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git commit failed: %v\n%s", err, string(out))
				}
				cmd = exec.Command("git", "update-ref", "refs/remotes/origin/main", "HEAD")
				cmd.Dir = workDir
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git update-ref failed: %v\n%s", err, string(out))
				}

				var out, errBuf bytes.Buffer
				if code := runCheck(checkArgs, &out, &errBuf); code != model.ExitIntegrityFail {
					t.Fatalf("tampered baseline exit = %d, want %d (stderr=%s)", code, model.ExitIntegrityFail, errBuf.String())
				}
			})
		})
	}
}
