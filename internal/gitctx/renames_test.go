package gitctx

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestParseNameStatusZ(t *testing.T) {
	t.Run("empty input", func(t *testing.T) {
		m, err := ParseNameStatusZ(nil)
		if err != nil {
			t.Fatalf("ParseNameStatusZ(nil) unexpected error: %v", err)
		}
		if len(m.OldToNew) != 0 || len(m.NewToOld) != 0 {
			t.Fatalf("expected empty RenameMap, got %+v", m)
		}
	})

	t.Run("mixed M A D R095 C098 and spaces in paths", func(t *testing.T) {
		raw := joinTokensZ(
			"M", "src/main.go",
			"A", "docs/new guide.md",
			"D", "legacy/old.txt",
			"R100", ".github/workflows/ci.yml", ".github/workflows/ci-main.yml",
			"R092", "infra/my folder/old.tf", "infra/nested dir/new.tf",
			"C098", "src/a.go", "src/a_copy.go",
		)
		m, err := ParseNameStatusZ(raw)
		if err != nil {
			t.Fatalf("ParseNameStatusZ() unexpected error: %v", err)
		}
		if len(m.OldToNew) != 2 {
			t.Fatalf("len(OldToNew) = %d, want 2 (%+v)", len(m.OldToNew), m.OldToNew)
		}
		if m.ResolveNewPath(".github/workflows/ci.yml") != ".github/workflows/ci-main.yml" || m.Similarity[".github/workflows/ci.yml"] != 100 {
			t.Fatalf("unexpected R100 mapping: %+v", m)
		}
		if m.ResolveOldPath("infra/nested dir/new.tf") != "infra/my folder/old.tf" || m.Similarity["infra/my folder/old.tf"] != 92 {
			t.Fatalf("unexpected R092 mapping with spaces: %+v", m)
		}
		if m.ResolveCurrentPath("unmodified/file.go") != "unmodified/file.go" {
			t.Fatal("expected unchanged path for non-renamed file")
		}
	})

	hostile := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{
			name:    "missing trailing NUL",
			raw:     []byte("R100\x00a.go\x00b.go"),
			wantErr: ErrGitCommandFailed,
		},
		{
			name:    "truncated rename record",
			raw:     joinTokensZ("R100", "a.go"),
			wantErr: ErrGitCommandFailed,
		},
		{
			name:    "truncated modify record",
			raw:     joinTokensZ("M"),
			wantErr: ErrGitCommandFailed,
		},
		{
			name:    "unknown status token",
			raw:     joinTokensZ("Z", "a.go"),
			wantErr: ErrGitCommandFailed,
		},
		{
			name:    "path traversal in old_path",
			raw:     joinTokensZ("R100", "../secret.tf", "infra/new.tf"),
			wantErr: ingest.ErrPathTraversal,
		},
		{
			name:    "path traversal in new_path",
			raw:     joinTokensZ("R100", "infra/old.tf", "../../etc/passwd"),
			wantErr: ingest.ErrPathTraversal,
		},
		{
			name:    "duplicate rename source",
			raw:     joinTokensZ("R100", "a.go", "b.go", "R100", "a.go", "c.go"),
			wantErr: ErrGitCommandFailed,
		},
		{
			name:    "duplicate rename target",
			raw:     joinTokensZ("R100", "a.go", "c.go", "R100", "b.go", "c.go"),
			wantErr: ErrGitCommandFailed,
		},
	}

	for _, tc := range hostile {
		t.Run("fail_"+tc.name, func(t *testing.T) {
			if _, err := ParseNameStatusZ(tc.raw); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseNameStatusZ() err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDetectRenamesRealGitRepo(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "repo")
	runGitCmd(t, "", "init", "--initial-branch=main", dir)
	configGitUser(t, dir)

	var lines []string
	for i := 1; i <= 30; i++ {
		lines = append(lines, fmt.Sprintf("  - name: step-%02d\n    run: echo line-%02d", i, i))
	}
	wfBase := "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + strings.Join(lines, "\n") + "\n"

	var tfLines []string
	for i := 1; i <= 30; i++ {
		tfLines = append(tfLines, fmt.Sprintf("variable \"v_%02d\" { default = \"val_%02d\" }", i, i))
	}
	tfBase := strings.Join(tfLines, "\n") + "\n"

	var replaceLines []string
	for i := 1; i <= 30; i++ {
		replaceLines = append(replaceLines, fmt.Sprintf("old_line_%02d = %d", i, i))
	}
	replaceBase := strings.Join(replaceLines, "\n") + "\n"

	writeGitFile(t, dir, ".github/workflows/ci.yml", wfBase)
	writeGitFile(t, dir, "infra/vars.tf", tfBase)
	writeGitFile(t, dir, "legacy/old_file.txt", replaceBase)
	runGitCmd(t, dir, "add", ".")
	runGitCmd(t, dir, "commit", "-m", "base commit")
	baseSHA := strings.TrimSpace(runGitCmd(t, dir, "rev-parse", "HEAD"))

	runGitCmd(t, dir, "checkout", "-b", "pr-renames")

	// 1. Pure R100 rename
	runGitCmd(t, dir, "mv", ".github/workflows/ci.yml", ".github/workflows/ci-renamed.yml")

	// 2. Rename + 1 small edit (>= 90% similarity)
	runGitCmd(t, dir, "mv", "infra/vars.tf", "infra/variables.tf")
	tfEdited := strings.Replace(tfBase, `default = "val_01"`, `default = "val_01_edited"`, 1)
	writeGitFile(t, dir, "infra/variables.tf", tfEdited)

	// 3. Low-similarity replacement (< 90%): delete old_file.txt and write completely different content
	runGitCmd(t, dir, "rm", "legacy/old_file.txt")
	var newContent []string
	for i := 1; i <= 30; i++ {
		newContent = append(newContent, fmt.Sprintf("completely_different_symbol_%d_xyz_%d", i*17, i*31))
	}
	writeGitFile(t, dir, "legacy/new_file.txt", strings.Join(newContent, "\n")+"\n")

	runGitCmd(t, dir, "add", ".")
	runGitCmd(t, dir, "commit", "-m", "renames and replacement")
	headSHA := strings.TrimSpace(runGitCmd(t, dir, "rev-parse", "HEAD"))

	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Reject similarity > 100
	if _, err := repo.DetectRenames(ctx, baseSHA, headSHA, 101); !errors.Is(err, ErrInvalidGitRef) {
		t.Fatalf("expected ErrInvalidGitRef for similarity > 100, got %v", err)
	}

	rmap, err := repo.DetectRenames(ctx, baseSHA, headSHA, 0) // defaults to 90%
	if err != nil {
		t.Fatalf("DetectRenames() error: %v", err)
	}

	if rmap.OldToNew[".github/workflows/ci.yml"] != ".github/workflows/ci-renamed.yml" {
		t.Fatalf("expected R100 workflow rename, got %+v", rmap.OldToNew)
	}
	if rmap.OldToNew["infra/vars.tf"] != "infra/variables.tf" {
		t.Fatalf("expected >=90%% terraform rename, got %+v", rmap.OldToNew)
	}
	if _, exists := rmap.OldToNew["legacy/old_file.txt"]; exists {
		t.Fatalf("low-similarity replacement must NOT be detected as rename: %+v", rmap.OldToNew)
	}
}

func TestRemapBaselineEntriesAndFindings(t *testing.T) {
	pk1, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]")
	pk2, _ := model.NewPrimaryKey("checkov", "CKV_AWS_1", "infra/main.tf", "aws_s3_bucket.b")
	dh := model.ComputeDetailHash("uses: actions/checkout@v3")

	entries := []model.BaselineEntry{
		{
			PrimaryKey: pk1,
			Tool:       "zizmor",
			RuleID:     "unpinned-uses",
			File:       ".github/workflows/ci.yml",
			Anchor:     "jobs.build.steps[actions/checkout]",
			DetailHash: dh,
			Count:      1,
			Severity:   model.SeverityMedium,
			FirstSeen:  "2026-01-01T00:00:00Z",
		},
		{
			PrimaryKey: pk2,
			Tool:       "checkov",
			RuleID:     "CKV_AWS_1",
			File:       "infra/main.tf",
			Anchor:     "aws_s3_bucket.b",
			DetailHash: dh,
			Count:      1,
			Severity:   model.SeverityHigh,
			FirstSeen:  "2026-01-01T00:00:00Z",
		},
	}

	rmap := RenameMap{
		OldToNew: map[string]string{
			".github/workflows/ci.yml": ".github/workflows/ci-renamed.yml",
		},
		NewToOld: map[string]string{
			".github/workflows/ci-renamed.yml": ".github/workflows/ci.yml",
		},
		Similarity: map[string]int{
			".github/workflows/ci.yml": 100,
		},
	}

	remapped, err := rmap.RemapBaselineEntries(entries)
	if err != nil {
		t.Fatalf("RemapBaselineEntries() error: %v", err)
	}
	if len(remapped) != 2 {
		t.Fatalf("len(remapped) = %d, want 2", len(remapped))
	}

	// Verify input slice was NOT mutated
	if entries[0].File != ".github/workflows/ci.yml" || entries[0].PrimaryKey != pk1 {
		t.Fatal("input BaselineEntry slice was mutated")
	}

	r0 := remapped[0]
	if !r0.WasRenamed || r0.OriginalFile != ".github/workflows/ci.yml" || r0.OriginalPrimaryKey != pk1 {
		t.Fatalf("unexpected rename lineage: %+v", r0)
	}
	if r0.Entry.File != ".github/workflows/ci-renamed.yml" {
		t.Fatalf("remapped File = %q, want .github/workflows/ci-renamed.yml", r0.Entry.File)
	}
	if r0.Entry.PrimaryKey != "zizmor|unpinned-uses|.github/workflows/ci-renamed.yml|jobs.build.steps[actions/checkout]" {
		t.Fatalf("remapped PrimaryKey = %q", r0.Entry.PrimaryKey)
	}
	if err := r0.Entry.Validate(); err != nil {
		t.Fatalf("remapped Entry.Validate() failed: %v", err)
	}

	if remapped[1].WasRenamed || remapped[1].Entry.File != "infra/main.tf" {
		t.Fatalf("non-renamed entry altered unexpectedly: %+v", remapped[1])
	}

	// RemapFindings
	findings := []model.Finding{
		{
			Tool:       "zizmor",
			RuleID:     "unpinned-uses",
			File:       ".github/workflows/ci.yml",
			Anchor:     "jobs.build.steps[actions/checkout]",
			PrimaryKey: pk1,
			DetailHash: dh,
			Severity:   model.SeverityMedium,
			Message:    "unpinned",
			Span:       model.SourceSpan{StartLine: 5},
		},
	}
	rf, err := rmap.RemapFindings(findings)
	if err != nil {
		t.Fatalf("RemapFindings() error: %v", err)
	}
	if rf[0].File != ".github/workflows/ci-renamed.yml" || rf[0].PrimaryKey == pk1 {
		t.Fatalf("RemapFindings() did not remap: %+v", rf[0])
	}
}
