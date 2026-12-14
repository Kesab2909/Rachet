package gitctx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

var (
	ErrInvalidGitRef    = errors.New("invalid git ref")
	ErrNotGitRepo       = errors.New("not a git repository")
	ErrObjectNotFound   = errors.New("git object not found")
	ErrGitCommandFailed = errors.New("git command failed")
)

// ExitCodeForError maps gitctx errors to deterministic Ratchet exit codes.
func ExitCodeForError(err error) model.ExitCode {
	if err == nil {
		return model.ExitPass
	}
	if errors.Is(err, ErrInvalidGitRef) || errors.Is(err, ErrNotGitRepo) {
		return model.ExitConfigError
	}
	if errors.Is(err, ingest.ErrPathTraversal) || errors.Is(err, ingest.ErrPayloadTooLarge) ||
		errors.Is(err, ErrBaselineDeleted) || errors.Is(err, ErrShallowHistoryTamperRisk) {
		return model.ExitIntegrityFail
	}
	if errors.Is(err, ErrObjectNotFound) || errors.Is(err, ErrGitCommandFailed) {
		return model.ExitInternalError
	}
	return model.ExitInternalError
}

// ValidateGitRef enforces strict allowlisting on Git ref names and commit SHAs
// to prevent Git option injection and refspec smuggling.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: empty ref", ErrInvalidGitRef)
	}
	if len(ref) > 256 {
		return fmt.Errorf("%w: ref exceeds 256 bytes", ErrInvalidGitRef)
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ".") || strings.HasPrefix(ref, "/") {
		return fmt.Errorf("%w: ref %q has forbidden leading character", ErrInvalidGitRef, ref)
	}
	if strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("%w: ref %q has forbidden trailing suffix", ErrInvalidGitRef, ref)
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return fmt.Errorf("%w: ref %q contains whitespace or control character", ErrInvalidGitRef, ref)
		}
	}
	for _, bad := range []string{"..", "@{", "//"} {
		if strings.Contains(ref, bad) {
			return fmt.Errorf("%w: ref %q contains forbidden sequence %q", ErrInvalidGitRef, ref, bad)
		}
	}
	if strings.ContainsAny(ref, "~^:?*[\\;") {
		return fmt.Errorf("%w: ref %q contains forbidden metacharacter", ErrInvalidGitRef, ref)
	}
	return nil
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHex := (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}

// Context captures resolved Git repository and branch/commit state for a Ratchet run.
type Context struct {
	RepoRoot             string
	TargetRef            string
	TargetTreeSHA        string
	TargetCommitSHA      string
	HeadCommitSHA        string
	HeadTreeSHA          string
	MergeBaseSHA         string
	BaseAheadOfMergeBase bool
	EventName            string
}

// Repo provides non-destructive read-only Git operations on a repository.
type Repo struct {
	root string
}

// Root returns the canonical repository root path.
func (r *Repo) Root() string {
	if r == nil {
		return ""
	}
	return r.root
}

// OpenRepo verifies dir is inside a valid Git working tree and resolves its canonical root.
func OpenRepo(dir string) (*Repo, error) {
	if dir == "" {
		dir = "."
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: %q is not an accessible directory", ErrNotGitRepo, dir)
	}

	cmd := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotGitRepo, err)
	}
	top := strings.TrimSpace(string(out))
	if top == "" {
		return nil, fmt.Errorf("%w: empty toplevel path", ErrNotGitRepo)
	}
	if resolved, err := filepath.EvalSymlinks(top); err == nil {
		top = resolved
	}
	return &Repo{root: top}, nil
}

// FetchTarget non-destructively fetches targetBranch from remote using partial-clone blob filtering
// with automatic fallback when partial clone filters are unsupported.
func (r *Repo) FetchTarget(ctx context.Context, remote string, targetBranch string) error {
	if remote == "" {
		remote = "origin"
	}
	if err := ValidateGitRef(remote); err != nil {
		return err
	}
	if err := ValidateGitRef(targetBranch); err != nil {
		return err
	}

	if _, err := r.runGit(ctx, "fetch", "--filter=blob:none", "--no-tags", "--", remote, targetBranch); err == nil {
		return nil
	}
	if _, err := r.runGit(ctx, "fetch", "--no-tags", "--", remote, targetBranch); err != nil {
		return fmt.Errorf("%w: git fetch %s %s: %v", ErrGitCommandFailed, remote, targetBranch, err)
	}
	return nil
}

// ResolveContext resolves target commit/tree, HEAD commit/tree, and merge-base without modifying the working tree.
func (r *Repo) ResolveContext(
	ctx context.Context,
	targetBranch string,
	headRef string,
	eventName string,
	mergeGroupBaseSHA string,
) (Context, error) {
	if err := ValidateGitRef(targetBranch); err != nil {
		return Context{}, err
	}
	if headRef == "" {
		headRef = "HEAD"
	} else if err := ValidateGitRef(headRef); err != nil {
		return Context{}, err
	}

	headCommit, err := r.revParse(ctx, headRef+"^{commit}")
	if err != nil {
		return Context{}, err
	}
	headTree, err := r.revParse(ctx, headRef+"^{tree}")
	if err != nil {
		return Context{}, err
	}

	var targetRef string
	var targetCommit string

	if eventName == "merge_group" && mergeGroupBaseSHA != "" {
		if err := ValidateGitRef(mergeGroupBaseSHA); err != nil {
			return Context{}, err
		}
		if !isHexSHA(mergeGroupBaseSHA) {
			return Context{}, fmt.Errorf("%w: merge_group base SHA %q must be 40 or 64 hex chars", ErrInvalidGitRef, mergeGroupBaseSHA)
		}
		targetRef = mergeGroupBaseSHA
		targetCommit, err = r.revParse(ctx, mergeGroupBaseSHA+"^{commit}")
		if err != nil {
			return Context{}, err
		}
	} else {
		remoteCandidate := "origin/" + targetBranch
		if commitSHA, err := r.revParse(ctx, remoteCandidate+"^{commit}"); err == nil {
			targetRef = remoteCandidate
			targetCommit = commitSHA
		} else {
			targetRef = targetBranch
			targetCommit, err = r.revParse(ctx, targetBranch+"^{commit}")
			if err != nil {
				return Context{}, err
			}
		}
	}

	targetTree, err := r.revParse(ctx, targetCommit+"^{tree}")
	if err != nil {
		return Context{}, err
	}

	mergeBaseOut, err := r.runGit(ctx, "merge-base", targetCommit, headCommit)
	if err != nil {
		return Context{}, fmt.Errorf("%w: merge-base failed: %v", ErrGitCommandFailed, err)
	}
	mergeBaseSHA := strings.TrimSpace(string(mergeBaseOut))

	return Context{
		RepoRoot:             r.root,
		TargetRef:            targetRef,
		TargetTreeSHA:        targetTree,
		TargetCommitSHA:      targetCommit,
		HeadCommitSHA:        headCommit,
		HeadTreeSHA:          headTree,
		MergeBaseSHA:         mergeBaseSHA,
		BaseAheadOfMergeBase: targetCommit != mergeBaseSHA,
		EventName:            eventName,
	}, nil
}

// ReadFileAtRef reads a blob from Git object storage at ref:repoRelPath within maxBytes.
// Returns (nil, false, nil) if the object does not exist at ref.
func (r *Repo) ReadFileAtRef(ctx context.Context, ref string, repoRelPath string, maxBytes int64) ([]byte, bool, error) {
	if err := ValidateGitRef(ref); err != nil {
		return nil, false, err
	}
	cleanPath, err := ingest.SanitizeArtifactPath(repoRelPath)
	if err != nil {
		return nil, false, err
	}
	if maxBytes <= 0 {
		return nil, false, fmt.Errorf("%w: maxBytes must be > 0", ingest.ErrInvalidLimitConfig)
	}

	spec := ref + ":" + cleanPath
	typeOut, err := r.runGit(ctx, "cat-file", "-t", spec)
	if err != nil {
		return nil, false, nil
	}
	objType := strings.TrimSpace(string(typeOut))
	if objType != "blob" {
		return nil, false, fmt.Errorf("%w: git object %q is %q, expected blob", ErrObjectNotFound, spec, objType)
	}

	cmd := exec.CommandContext(ctx, "git", "show", spec)
	cmd.Dir = r.root
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, fmt.Errorf("%w: stdout pipe: %v", ErrGitCommandFailed, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Errorf("%w: start git show: %v", ErrGitCommandFailed, err)
	}

	data, readErr := ingest.ReadBounded(stdout, maxBytes)
	if readErr != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil, false, readErr
	}
	if err := cmd.Wait(); err != nil {
		return nil, false, fmt.Errorf("%w: git show %q failed: %v", ErrGitCommandFailed, spec, err)
	}
	return data, true, nil
}

// ChangedFiles returns sorted, deduplicated, sanitized workspace-relative POSIX paths changed between baseRef and headRef.
func (r *Repo) ChangedFiles(ctx context.Context, baseRef string, headRef string) ([]string, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return nil, err
	}
	if err := ValidateGitRef(headRef); err != nil {
		return nil, err
	}

	out, err := r.runGit(ctx, "diff", "--name-only", "-z", baseRef, headRef, "--")
	if err != nil {
		return nil, fmt.Errorf("%w: git diff failed: %v", ErrGitCommandFailed, err)
	}

	seen := make(map[string]struct{})
	var files []string
	for _, rawPart := range bytes.Split(out, []byte{0}) {
		if len(rawPart) == 0 {
			continue
		}
		clean, err := ingest.SanitizeArtifactPath(string(rawPart))
		if err != nil {
			return nil, err
		}
		if _, exists := seen[clean]; !exists {
			seen[clean] = struct{}{}
			files = append(files, clean)
		}
	}
	slices.Sort(files)
	return files, nil
}

// IsWorkingTreeDirty reports whether the working directory has uncommitted changes.
func (r *Repo) IsWorkingTreeDirty(ctx context.Context) (bool, error) {
	out, err := r.runGit(ctx, "status", "--porcelain")
	if err != nil {
		return false, fmt.Errorf("%w: git status failed: %v", ErrGitCommandFailed, err)
	}
	return len(bytes.TrimSpace(out)) > 0, nil
}

func (r *Repo) revParse(ctx context.Context, rev string) (string, error) {
	out, err := r.runGit(ctx, "rev-parse", "--verify", rev)
	if err != nil {
		return "", fmt.Errorf("%w: rev-parse %q failed: %v", ErrGitCommandFailed, rev, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (r *Repo) runGit(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = r.root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
