package gitctx

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

// DefaultRenameSimilarityThreshold is the default Git rename similarity percentage (90%).
const DefaultRenameSimilarityThreshold = 90

// RenameMap stores bidirectional old<->new workspace-relative POSIX path mappings
// and their Git rename similarity scores.
type RenameMap struct {
	OldToNew   map[string]string
	NewToOld   map[string]string
	Similarity map[string]int
}

// RemappedBaselineEntry wraps a BaselineEntry with optional rename lineage metadata.
type RemappedBaselineEntry struct {
	Entry              model.BaselineEntry
	WasRenamed         bool
	OriginalFile       string
	OriginalPrimaryKey model.PrimaryKey
}

// DetectRenames runs git diff --find-renames=<pct>% --diff-filter=R --name-status -z
// between baseRef and headRef and returns a validated RenameMap.
func (r *Repo) DetectRenames(ctx context.Context, baseRef string, headRef string, similarityPct int) (RenameMap, error) {
	if err := ValidateGitRef(baseRef); err != nil {
		return RenameMap{}, err
	}
	if err := ValidateGitRef(headRef); err != nil {
		return RenameMap{}, err
	}
	if similarityPct <= 0 {
		similarityPct = DefaultRenameSimilarityThreshold
	}
	if similarityPct > 100 {
		return RenameMap{}, fmt.Errorf("%w: rename similarity %d%% exceeds 100%%", ErrInvalidGitRef, similarityPct)
	}

	out, err := r.runGit(
		ctx,
		"diff",
		fmt.Sprintf("--find-renames=%d%%", similarityPct),
		"--diff-filter=R",
		"--name-status",
		"-z",
		baseRef,
		headRef,
		"--",
	)
	if err != nil {
		return RenameMap{}, fmt.Errorf("%w: git diff rename detection failed: %v", ErrGitCommandFailed, err)
	}
	return ParseNameStatusZ(out)
}

// ParseNameStatusZ parses NUL-delimited `git diff --name-status -z` output into a RenameMap.
func ParseNameStatusZ(raw []byte) (RenameMap, error) {
	m := RenameMap{
		OldToNew:   make(map[string]string),
		NewToOld:   make(map[string]string),
		Similarity: make(map[string]int),
	}
	if len(raw) == 0 {
		return m, nil
	}
	if raw[len(raw)-1] != 0 {
		return RenameMap{}, fmt.Errorf("%w: git diff -z output missing trailing NUL", ErrGitCommandFailed)
	}

	rawTokens := bytes.Split(raw[:len(raw)-1], []byte{0})
	i := 0
	for i < len(rawTokens) {
		status := string(rawTokens[i])
		i++
		if status == "" {
			return RenameMap{}, fmt.Errorf("%w: empty status token in git diff -z output", ErrGitCommandFailed)
		}

		switch status[0] {
		case 'R':
			score, err := parseSimilarityScore(status[1:])
			if err != nil {
				return RenameMap{}, fmt.Errorf("%w: invalid rename status %q: %v", ErrGitCommandFailed, status, err)
			}
			if i+1 >= len(rawTokens) {
				return RenameMap{}, fmt.Errorf("%w: truncated rename record for status %q", ErrGitCommandFailed, status)
			}
			oldPath, err := ingest.SanitizeArtifactPath(string(rawTokens[i]))
			if err != nil {
				return RenameMap{}, err
			}
			newPath, err := ingest.SanitizeArtifactPath(string(rawTokens[i+1]))
			if err != nil {
				return RenameMap{}, err
			}
			i += 2

			if _, exists := m.OldToNew[oldPath]; exists {
				return RenameMap{}, fmt.Errorf("%w: duplicate rename source %q", ErrGitCommandFailed, oldPath)
			}
			if _, exists := m.NewToOld[newPath]; exists {
				return RenameMap{}, fmt.Errorf("%w: duplicate rename target %q", ErrGitCommandFailed, newPath)
			}

			m.OldToNew[oldPath] = newPath
			m.NewToOld[newPath] = oldPath
			m.Similarity[oldPath] = score

		case 'C':
			if _, err := parseSimilarityScore(status[1:]); err != nil {
				return RenameMap{}, fmt.Errorf("%w: invalid copy status %q: %v", ErrGitCommandFailed, status, err)
			}
			if i+1 >= len(rawTokens) {
				return RenameMap{}, fmt.Errorf("%w: truncated copy record for status %q", ErrGitCommandFailed, status)
			}
			if _, err := ingest.SanitizeArtifactPath(string(rawTokens[i])); err != nil {
				return RenameMap{}, err
			}
			if _, err := ingest.SanitizeArtifactPath(string(rawTokens[i+1])); err != nil {
				return RenameMap{}, err
			}
			i += 2

		case 'A', 'M', 'D', 'T', 'U', 'X', 'B':
			if len(status) != 1 {
				return RenameMap{}, fmt.Errorf("%w: unexpected status %q", ErrGitCommandFailed, status)
			}
			if i >= len(rawTokens) {
				return RenameMap{}, fmt.Errorf("%w: truncated record for status %q", ErrGitCommandFailed, status)
			}
			if _, err := ingest.SanitizeArtifactPath(string(rawTokens[i])); err != nil {
				return RenameMap{}, err
			}
			i++

		default:
			return RenameMap{}, fmt.Errorf("%w: unknown git diff status %q", ErrGitCommandFailed, status)
		}
	}

	return m, nil
}

func parseSimilarityScore(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("missing similarity score")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 100 {
		return 0, fmt.Errorf("invalid score %q", s)
	}
	return n, nil
}

// RemapBaselineEntries returns a new slice of RemappedBaselineEntry with File and PrimaryKey
// updated for any renamed paths while preserving original lineage metadata.
func (m RenameMap) RemapBaselineEntries(entries []model.BaselineEntry) ([]RemappedBaselineEntry, error) {
	out := make([]RemappedBaselineEntry, 0, len(entries))
	for _, entry := range entries {
		newPath, ok := m.OldToNew[entry.File]
		if !ok || newPath == entry.File {
			out = append(out, RemappedBaselineEntry{
				Entry:      entry,
				WasRenamed: false,
			})
			continue
		}

		remappedPK, err := entry.PrimaryKey.WithRemappedFile(newPath)
		if err != nil {
			return nil, fmt.Errorf("remap primary key for %q -> %q: %w", entry.File, newPath, err)
		}

		updated := entry
		updated.File = newPath
		updated.PrimaryKey = remappedPK
		if err := updated.Validate(); err != nil {
			return nil, fmt.Errorf("remapped baseline entry invalid for %q: %w", newPath, err)
		}

		out = append(out, RemappedBaselineEntry{
			Entry:              updated,
			WasRenamed:         true,
			OriginalFile:       entry.File,
			OriginalPrimaryKey: entry.PrimaryKey,
		})
	}
	return out, nil
}

// RemapFindings returns a new slice of Findings with File and PrimaryKey updated for renamed paths.
func (m RenameMap) RemapFindings(findings []model.Finding) ([]model.Finding, error) {
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		newPath, ok := m.OldToNew[f.File]
		if !ok || newPath == f.File {
			out = append(out, f)
			continue
		}
		remappedPK, err := f.PrimaryKey.WithRemappedFile(newPath)
		if err != nil {
			return nil, err
		}
		updated := f
		updated.File = newPath
		updated.PrimaryKey = remappedPK
		if err := updated.Validate(); err != nil {
			return nil, err
		}
		out = append(out, updated)
	}
	return out, nil
}

// ResolveNewPath returns the new path for oldPath if renamed, otherwise returns oldPath.
func (m RenameMap) ResolveNewPath(oldPath string) string {
	if newPath, ok := m.OldToNew[oldPath]; ok {
		return newPath
	}
	return oldPath
}

// ResolveCurrentPath is an alias for ResolveNewPath.
func (m RenameMap) ResolveCurrentPath(oldPath string) string {
	return m.ResolveNewPath(oldPath)
}

// ResolveOldPath returns the original path for newPath if renamed, otherwise returns newPath.
func (m RenameMap) ResolveOldPath(newPath string) string {
	if oldPath, ok := m.NewToOld[newPath]; ok {
		return oldPath
	}
	return newPath
}

func joinTokensZ(tokens ...string) []byte {
	return []byte(strings.Join(tokens, "\x00") + "\x00")
}
