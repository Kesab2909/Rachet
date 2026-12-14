package gitctx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestValidateGitRefAndExitCodes(t *testing.T) {
	valid := []string{
		"main",
		"origin/main",
		"release/2026.12",
		"feature_123",
		"HEAD",
		strings.Repeat("a", 40),
		strings.Repeat("b", 64),
	}
	for _, ref := range valid {
		if err := ValidateGitRef(ref); err != nil {
			t.Errorf("ValidateGitRef(%q) unexpected error: %v", ref, err)
		}
	}

	hostile := []string{
		"",
		"--upload-pack=evil",
		"-f",
		".hidden",
		"/leading-slash",
		"trailing-slash/",
		"trailing-dot.",
		"branch.lock",
		"main..evil",
		"../HEAD",
		"main:secret",
		"main;rm -rf",
		"main;rm",
		"main@{0}",
		"main~1",
		"main^2",
		"main?x",
		"main*x",
		"main[0]",
		`main\x`,
		"main\nHEAD",
		"main\x00HEAD",
		strings.Repeat("a", 257),
	}
	for _, ref := range hostile {
		err := ValidateGitRef(ref)
		if !errors.Is(err, ErrInvalidGitRef) {
			t.Errorf("ValidateGitRef(%q) err = %v, want ErrInvalidGitRef", ref, err)
		}
		if got := ExitCodeForError(err); got != model.ExitConfigError {
			t.Errorf("ExitCodeForError(%v) = %v, want ExitConfigError", err, got)
		}
	}

	// ExitCodeForError mapping matrix
	if ExitCodeForError(nil) != model.ExitPass {
		t.Fatal("ExitCodeForError(nil) != ExitPass")
	}
	if ExitCodeForError(ErrNotGitRepo) != model.ExitConfigError {
		t.Fatal("ExitCodeForError(ErrNotGitRepo) != ExitConfigError")
	}
	if ExitCodeForError(ingest.ErrPathTraversal) != model.ExitIntegrityFail {
		t.Fatal("ExitCodeForError(ErrPathTraversal) != ExitIntegrityFail")
	}
	if ExitCodeForError(ingest.ErrPayloadTooLarge) != model.ExitIntegrityFail {
		t.Fatal("ExitCodeForError(ErrPayloadTooLarge) != ExitIntegrityFail")
	}
	if ExitCodeForError(ErrObjectNotFound) != model.ExitInternalError {
		t.Fatal("ExitCodeForError(ErrObjectNotFound) != ExitInternalError")
	}
	if ExitCodeForError(ErrGitCommandFailed) != model.ExitInternalError {
		t.Fatal("ExitCodeForError(ErrGitCommandFailed) != ExitInternalError")
	}

	// OpenRepo on non-git dir fails closed
	nonRepo := t.TempDir()
	if _, err := OpenRepo(nonRepo); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("OpenRepo(nonRepo) err = %v, want ErrNotGitRepo", err)
	}
}

func TestGitRepoNonDestructiveLifecycle(t *testing.T) {
	ctx := context.Background()

	bareDir := filepath.Join(t.TempDir(), "origin.git")
	runGitCmd(t, "", "init", "--bare", "--initial-branch=main", bareDir)

	// Seed repo on main and push to bare origin
	seedDir := filepath.Join(t.TempDir(), "seed")
	runGitCmd(t, "", "clone", bareDir, seedDir)
	configGitUser(t, seedDir)
	runGitCmd(t, seedDir, "checkout", "-b", "main")

	writeGitFile(t, seedDir, ".ratchet.yml", "version: 1\nmode: shadow\n")
	writeGitFile(t, seedDir, ".github/ratchet/baseline.json", `{"entries":[]}`)
	writeGitFile(t, seedDir, "src/app.go", "package main\n")
	runGitCmd(t, seedDir, "add", ".")
	runGitCmd(t, seedDir, "commit", "-m", "initial main")
	runGitCmd(t, seedDir, "push", "-u", "origin", "main")
	baseMainSHA := strings.TrimSpace(runGitCmd(t, seedDir, "rev-parse", "HEAD"))

	// Clone working repo at initial main
	workDir := filepath.Join(t.TempDir(), "work")
	runGitCmd(t, "", "clone", bareDir, workDir)
	configGitUser(t, workDir)

	// Create PR branch and modify files on PR branch
	runGitCmd(t, workDir, "checkout", "-b", "feature/pr-1")
	writeGitFile(t, workDir, ".ratchet.yml", "version: 1\nmode: enforce # PR attempted tamper\n")
	writeGitFile(t, workDir, ".github/ratchet/baseline.json", `{"tampered":true}`)
	writeGitFile(t, workDir, "src/app.go", "package main\nfunc hi() {}\n")
	runGitCmd(t, workDir, "add", ".")
	runGitCmd(t, workDir, "commit", "-m", "pr changes")

	// Leave uncommitted dirty changes in working tree
	const dirtyContent = "DIRTY_UNCOMMITTED_EDIT\n"
	writeGitFile(t, workDir, ".ratchet.yml", dirtyContent)

	// Advance main on origin with a second commit
	writeGitFile(t, seedDir, ".ratchet.yml", "version: 1\nmode: enforce\ntarget: main-v2\n")
	runGitCmd(t, seedDir, "add", ".ratchet.yml")
	runGitCmd(t, seedDir, "commit", "-m", "advance main")
	runGitCmd(t, seedDir, "push", "origin", "main")
	advancedMainSHA := strings.TrimSpace(runGitCmd(t, seedDir, "rev-parse", "HEAD"))

	repo, err := OpenRepo(workDir)
	if err != nil {
		t.Fatalf("OpenRepo(workDir) error: %v", err)
	}

	if err := repo.FetchTarget(ctx, "origin", "main"); err != nil {
		t.Fatalf("FetchTarget() error: %v", err)
	}

	gctx, err := repo.ResolveContext(ctx, "main", "HEAD", "pull_request", "")
	if err != nil {
		t.Fatalf("ResolveContext() error: %v", err)
	}
	if gctx.TargetRef != "origin/main" {
		t.Fatalf("TargetRef = %q, want origin/main", gctx.TargetRef)
	}
	if gctx.TargetCommitSHA != advancedMainSHA {
		t.Fatalf("TargetCommitSHA = %q, want %q", gctx.TargetCommitSHA, advancedMainSHA)
	}
	if gctx.MergeBaseSHA != baseMainSHA {
		t.Fatalf("MergeBaseSHA = %q, want %q", gctx.MergeBaseSHA, baseMainSHA)
	}
	if !gctx.BaseAheadOfMergeBase {
		t.Fatal("expected BaseAheadOfMergeBase == true when origin/main advanced")
	}

	// ReadFileAtRef reads origin/main content, NOT PR branch or dirty working tree
	cfgBytes, exists, err := repo.ReadFileAtRef(ctx, gctx.TargetRef, ".ratchet.yml", ingest.MaxYAMLBytes)
	if err != nil || !exists {
		t.Fatalf("ReadFileAtRef(.ratchet.yml) exists=%v err=%v", exists, err)
	}
	if string(cfgBytes) != "version: 1\nmode: enforce\ntarget: main-v2\n" {
		t.Fatalf("ReadFileAtRef returned unexpected content: %q", string(cfgBytes))
	}

	// Verify dirty working tree file remained 100% untouched
	dirtyOnDisk, err := os.ReadFile(filepath.Join(workDir, ".ratchet.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(dirtyOnDisk) != dirtyContent {
		t.Fatalf("working tree dirty file was modified: got %q, want %q", string(dirtyOnDisk), dirtyContent)
	}
	dirty, err := repo.IsWorkingTreeDirty(ctx)
	if err != nil || !dirty {
		t.Fatalf("IsWorkingTreeDirty() = (%v, %v), want (true, nil)", dirty, err)
	}

	// Missing file returns exists=false, err=nil
	if _, exists, err := repo.ReadFileAtRef(ctx, gctx.TargetRef, "does/not/exist.yml", ingest.MaxYAMLBytes); err != nil || exists {
		t.Fatalf("missing file returned exists=%v err=%v, want (false, nil)", exists, err)
	}

	// Oversized blob fails closed with ErrPayloadTooLarge
	if _, _, err := repo.ReadFileAtRef(ctx, gctx.TargetRef, ".ratchet.yml", 10); !errors.Is(err, ingest.ErrPayloadTooLarge) {
		t.Fatalf("oversized blob err = %v, want ErrPayloadTooLarge", err)
	}

	// ChangedFiles between merge-base and HEAD
	changed, err := repo.ChangedFiles(ctx, gctx.MergeBaseSHA, gctx.HeadCommitSHA)
	if err != nil {
		t.Fatalf("ChangedFiles() error: %v", err)
	}
	wantChanged := []string{".github/ratchet/baseline.json", ".ratchet.yml", "src/app.go"}
	if !slices.Equal(changed, wantChanged) {
		t.Fatalf("ChangedFiles() = %v, want %v", changed, wantChanged)
	}

	// merge_group event resolution uses mergeGroupBaseSHA
	mgCtx, err := repo.ResolveContext(ctx, "main", "HEAD", "merge_group", baseMainSHA)
	if err != nil {
		t.Fatalf("ResolveContext(merge_group) error: %v", err)
	}
	if mgCtx.TargetCommitSHA != baseMainSHA || mgCtx.BaseAheadOfMergeBase {
		t.Fatalf("unexpected merge_group context: %+v", mgCtx)
	}

	// Clean branch rebased onto origin/main has BaseAheadOfMergeBase == false
	cleanWork := filepath.Join(t.TempDir(), "clean")
	runGitCmd(t, "", "clone", bareDir, cleanWork)
	configGitUser(t, cleanWork)
	runGitCmd(t, cleanWork, "checkout", "-b", "feature/rebased")
	writeGitFile(t, cleanWork, "new.txt", "ok\n")
	runGitCmd(t, cleanWork, "add", "new.txt")
	runGitCmd(t, cleanWork, "commit", "-m", "rebased commit")

	rebasedRepo, err := OpenRepo(cleanWork)
	if err != nil {
		t.Fatal(err)
	}
	rebasedCtx, err := rebasedRepo.ResolveContext(ctx, "main", "HEAD", "pull_request", "")
	if err != nil {
		t.Fatal(err)
	}
	if rebasedCtx.BaseAheadOfMergeBase {
		t.Fatalf("expected BaseAheadOfMergeBase == false on rebased branch, got %+v", rebasedCtx)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\noutput: %s", args, err, string(out))
	}
	return string(out)
}

func configGitUser(t *testing.T, dir string) {
	t.Helper()
	runGitCmd(t, dir, "config", "user.email", "ratchet-test@example.com")
	runGitCmd(t, dir, "config", "user.name", "Ratchet Test")
}

func writeGitFile(t *testing.T, root, relPOSIX, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relPOSIX))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
