package gitctx

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestCheckBaselineLifecycle(t *testing.T) {
	ctx := context.Background()

	t.Run("present on origin/main", func(t *testing.T) {
		_, workDir := setupBareAndClone(t, func(seed string) {
			writeGitFile(t, seed, ".github/ratchet/baseline.json", `{"entries":[]}`)
		})

		repo, err := OpenRepo(workDir)
		if err != nil {
			t.Fatal(err)
		}
		status, err := repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef: "origin/main",
		})
		if err != nil {
			t.Fatalf("CheckBaselineLifecycle() unexpected error: %v", err)
		}
		if status.State != BaselineStatePresent {
			t.Fatalf("State = %q, want %q", status.State, BaselineStatePresent)
		}
		if status.EffectiveModeOverride != nil {
			t.Fatalf("EffectiveModeOverride = %v, want nil", status.EffectiveModeOverride)
		}
	})

	t.Run("first-time bootstrap without baseline history", func(t *testing.T) {
		_, workDir := setupBareAndClone(t, func(seed string) {
			writeGitFile(t, seed, "README.md", "# hello\n")
		})

		repo, err := OpenRepo(workDir)
		if err != nil {
			t.Fatal(err)
		}
		status, err := repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef: "origin/main",
		})
		if err != nil {
			t.Fatalf("CheckBaselineLifecycle() unexpected error: %v", err)
		}
		if status.State != BaselineStateBootstrap {
			t.Fatalf("State = %q, want %q", status.State, BaselineStateBootstrap)
		}
		if status.EffectiveModeOverride == nil || *status.EffectiveModeOverride != model.ModeShadow {
			t.Fatalf("EffectiveModeOverride = %v, want shadow", status.EffectiveModeOverride)
		}
	})

	t.Run("deleted baseline in history fails closed", func(t *testing.T) {
		bareDir := filepath.Join(t.TempDir(), "origin.git")
		runGitCmd(t, "", "init", "--bare", "--initial-branch=main", bareDir)

		seedDir := filepath.Join(t.TempDir(), "seed")
		runGitCmd(t, "", "clone", bareDir, seedDir)
		configGitUser(t, seedDir)
		runGitCmd(t, seedDir, "checkout", "-b", "main")

		writeGitFile(t, seedDir, "README.md", "# repo\n")
		runGitCmd(t, seedDir, "add", "README.md")
		runGitCmd(t, seedDir, "commit", "-m", "commit 1")

		writeGitFile(t, seedDir, ".github/ratchet/baseline.json", `{"entries":[]}`)
		runGitCmd(t, seedDir, "add", ".github/ratchet/baseline.json")
		runGitCmd(t, seedDir, "commit", "-m", "commit 2 add baseline")

		runGitCmd(t, seedDir, "rm", ".github/ratchet/baseline.json")
		runGitCmd(t, seedDir, "commit", "-m", "commit 3 delete baseline")
		deletedCommit := strings.TrimSpace(runGitCmd(t, seedDir, "rev-parse", "HEAD"))
		runGitCmd(t, seedDir, "push", "-u", "origin", "main")

		workDir := filepath.Join(t.TempDir(), "work")
		runGitCmd(t, "", "clone", bareDir, workDir)

		repo, err := OpenRepo(workDir)
		if err != nil {
			t.Fatal(err)
		}
		status, err := repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef: "origin/main",
		})
		if !errors.Is(err, ErrBaselineDeleted) {
			t.Fatalf("err = %v, want ErrBaselineDeleted", err)
		}
		if ExitCodeForError(err) != model.ExitIntegrityFail {
			t.Fatalf("ExitCodeForError(err) = %v, want ExitIntegrityFail (2)", ExitCodeForError(err))
		}
		if status.State != BaselineStateDeleted || status.LastHistoricalCommit != deletedCommit {
			t.Fatalf("unexpected status: %+v (want LastHistoricalCommit=%q)", status, deletedCommit)
		}
	})

	t.Run("deleted baseline caught by RATCHET_INITIALIZED=true", func(t *testing.T) {
		_, workDir := setupBareAndClone(t, func(seed string) {
			writeGitFile(t, seed, "README.md", "# squashed repo\n")
		})

		repo, err := OpenRepo(workDir)
		if err != nil {
			t.Fatal(err)
		}
		status, err := repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef:             "origin/main",
			RatchetInitializedEnv: "true",
		})
		if !errors.Is(err, ErrBaselineDeleted) {
			t.Fatalf("err = %v, want ErrBaselineDeleted", err)
		}
		if ExitCodeForError(err) != model.ExitIntegrityFail {
			t.Fatalf("ExitCodeForError(err) = %v, want ExitIntegrityFail (2)", ExitCodeForError(err))
		}
		if status.State != BaselineStateDeleted || !status.TriggeredByEnvSignal {
			t.Fatalf("unexpected status: %+v", status)
		}
	})

	t.Run("shallow clone without baseline fails closed", func(t *testing.T) {
		bareDir := filepath.Join(t.TempDir(), "origin.git")
		runGitCmd(t, "", "init", "--bare", "--initial-branch=main", bareDir)

		seedDir := filepath.Join(t.TempDir(), "seed")
		runGitCmd(t, "", "clone", bareDir, seedDir)
		configGitUser(t, seedDir)
		runGitCmd(t, seedDir, "checkout", "-b", "main")

		writeGitFile(t, seedDir, "a.txt", "1\n")
		runGitCmd(t, seedDir, "add", "a.txt")
		runGitCmd(t, seedDir, "commit", "-m", "c1")

		writeGitFile(t, seedDir, "b.txt", "2\n")
		runGitCmd(t, seedDir, "add", "b.txt")
		runGitCmd(t, seedDir, "commit", "-m", "c2")
		runGitCmd(t, seedDir, "push", "-u", "origin", "main")

		shallowDir := filepath.Join(t.TempDir(), "shallow")
		fileURL := "file://" + filepath.ToSlash(bareDir)
		runGitCmd(t, "", "clone", "--depth=1", fileURL, shallowDir)

		repo, err := OpenRepo(shallowDir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef: "origin/main",
		})
		if !errors.Is(err, ErrShallowHistoryTamperRisk) {
			t.Fatalf("err = %v, want ErrShallowHistoryTamperRisk", err)
		}
		if ExitCodeForError(err) != model.ExitIntegrityFail {
			t.Fatalf("ExitCodeForError(err) = %v, want ExitIntegrityFail (2)", ExitCodeForError(err))
		}
	})

	t.Run("hostile BaselinePath and invalid TargetRef fail closed", func(t *testing.T) {
		_, workDir := setupBareAndClone(t, func(seed string) {
			writeGitFile(t, seed, "README.md", "# test\n")
		})
		repo, err := OpenRepo(workDir)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef:    "origin/main",
			BaselinePath: "../secret.json",
		}); !errors.Is(err, ingest.ErrPathTraversal) {
			t.Fatalf("expected ErrPathTraversal for ../secret.json, got %v", err)
		}

		if _, err := repo.CheckBaselineLifecycle(ctx, BootstrapCheckOptions{
			TargetRef: "--evil",
		}); !errors.Is(err, ErrInvalidGitRef) {
			t.Fatalf("expected ErrInvalidGitRef for --evil, got %v", err)
		}
	})
}

func setupBareAndClone(t *testing.T, seedFn func(seedDir string)) (bareDir string, workDir string) {
	t.Helper()
	bareDir = filepath.Join(t.TempDir(), "origin.git")
	runGitCmd(t, "", "init", "--bare", "--initial-branch=main", bareDir)

	seedDir := filepath.Join(t.TempDir(), "seed")
	runGitCmd(t, "", "clone", bareDir, seedDir)
	configGitUser(t, seedDir)
	runGitCmd(t, seedDir, "checkout", "-b", "main")
	seedFn(seedDir)
	runGitCmd(t, seedDir, "add", ".")
	runGitCmd(t, seedDir, "commit", "-m", "seed")
	runGitCmd(t, seedDir, "push", "-u", "origin", "main")

	workDir = filepath.Join(t.TempDir(), "work")
	runGitCmd(t, "", "clone", bareDir, workDir)
	return bareDir, workDir
}
