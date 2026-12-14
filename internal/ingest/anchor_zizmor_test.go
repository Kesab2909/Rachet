package ingest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestZizmorExtractorStepKeyPriorityAndScopes(t *testing.T) {
	workflow := `name: CI
permissions: write-all
on: push

jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - run: echo hi
      - id: deploy_prod
        name: Deploy
        uses: actions/checkout@v4
      - name: Checkout Repo
        uses: actions/checkout@v4
      - uses: actions/checkout@v3
      - uses: docker://alpine:3.19
`
	repoRoot := writeTempWorkflow(t, ".github/workflows/deploy.yml", workflow)
	ext := NewZizmorExtractor()
	if ext.ToolName() != "zizmor" {
		t.Fatalf("ToolName() = %q, want zizmor", ext.ToolName())
	}

	// Non-zizmor tool is ignored cleanly
	if _, matched, err := ext.ExtractAnchor(AnchorContext{Tool: "semgrep"}); err != nil || matched {
		t.Fatalf("non-zizmor tool got matched=%v err=%v, want false, nil", matched, err)
	}

	tests := []struct {
		name       string
		line       int
		wantAnchor string
	}{
		{name: "workflow-level permissions", line: 2, wantAnchor: "workflow:permissions"},
		{name: "job-level permissions", line: 8, wantAnchor: "jobs.deploy"},
		{name: "unnamed run step uses index:0", line: 10, wantAnchor: "jobs.deploy.steps[index:0]"},
		{name: "step id takes priority over name and uses", line: 12, wantAnchor: "jobs.deploy.steps[deploy_prod]"},
		{name: "step name takes priority over uses", line: 14, wantAnchor: "jobs.deploy.steps[Checkout Repo]"},
		{name: "uses target strips @ref", line: 16, wantAnchor: "jobs.deploy.steps[actions/checkout]"},
		{name: "docker uses preserves tag", line: 17, wantAnchor: "jobs.deploy.steps[docker://alpine:3.19]"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, matched, err := ext.ExtractAnchor(AnchorContext{
				Tool:     "zizmor",
				RuleID:   "unpinned-uses",
				File:     ".github/workflows/deploy.yml",
				Span:     model.SourceSpan{StartLine: tc.line},
				RepoRoot: repoRoot,
			})
			if err != nil {
				t.Fatalf("ExtractAnchor() unexpected error: %v", err)
			}
			if !matched {
				t.Fatal("ExtractAnchor() matched = false, want true")
			}
			if res.Anchor != tc.wantAnchor {
				t.Fatalf("Anchor = %q, want %q", res.Anchor, tc.wantAnchor)
			}
			if res.WeakAnchor {
				t.Fatal("WeakAnchor = true, want false")
			}
			if strings.HasPrefix(tc.wantAnchor, "jobs.deploy.steps[") && res.DetailSnippet == "" {
				t.Fatal("expected non-empty DetailSnippet for step match when ctx.Snippet is empty")
			}
		})
	}
}

func TestZizmorActionBumpInvarianceWithParseSARIF(t *testing.T) {
	makeSARIF := func(usesLine string, lineNum int) string {
		return fmt.Sprintf(`{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor" } },
    "results": [{
      "ruleId": "unpinned-uses",
      "level": "warning",
      "message": { "text": "unpinned action reference" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": ".github/workflows/deploy.yml" },
          "region": {
            "startLine": %d,
            "snippet": { "text": %q }
          }
        }
      }]
    }]
  }]
}`, lineNum, usesLine)
	}

	wfV3 := `on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
`
	wfV4 := `on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
`

	rootV3 := writeTempWorkflow(t, ".github/workflows/deploy.yml", wfV3)
	rootV4 := writeTempWorkflow(t, ".github/workflows/deploy.yml", wfV4)

	opts := func(root string) ParseOptions {
		return ParseOptions{
			RepoRoot: root,
			Extractors: map[string]AnchorExtractor{
				"zizmor": NewZizmorExtractor(),
			},
		}
	}

	pV3, err := ParseSARIF(strings.NewReader(makeSARIF("uses: actions/checkout@v3", 6)), opts(rootV3))
	if err != nil {
		t.Fatalf("ParseSARIF(v3) error: %v", err)
	}
	pV4, err := ParseSARIF(strings.NewReader(makeSARIF("uses: actions/checkout@v4", 6)), opts(rootV4))
	if err != nil {
		t.Fatalf("ParseSARIF(v4) error: %v", err)
	}

	fV3, fV4 := pV3.Findings[0], pV4.Findings[0]
	wantPK := model.PrimaryKey("zizmor|unpinned-uses|.github/workflows/deploy.yml|jobs.deploy.steps[actions/checkout]")
	if fV3.PrimaryKey != wantPK || fV4.PrimaryKey != wantPK {
		t.Fatalf("PrimaryKey mismatch:\nv3: %q\nv4: %q\nwant: %q", fV3.PrimaryKey, fV4.PrimaryKey, wantPK)
	}
	if fV3.DetailHash == fV4.DetailHash {
		t.Fatal("expected DetailHash to differ when @v3 is bumped to @v4")
	}
}

func TestZizmorLineShiftAndReorderingInvariance(t *testing.T) {
	wfBefore := `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4
      - name: Run Tests
        run: go test ./...
`
	var padding strings.Builder
	for i := 0; i < 25; i++ {
		padding.WriteString("# padding comment\n\n")
	}
	wfAfter := padding.String() + `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Run Tests
        run: go test ./...
      - name: Checkout
        uses: actions/checkout@v4
`

	rootBefore := writeTempWorkflow(t, ".github/workflows/ci.yml", wfBefore)
	rootAfter := writeTempWorkflow(t, ".github/workflows/ci.yml", wfAfter)

	sarifAt := func(line int) string {
		return fmt.Sprintf(`{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "zizmor" } },
    "results": [{
      "ruleId": "unpinned-uses",
      "message": { "text": "unpinned" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": ".github/workflows/ci.yml" },
          "region": { "startLine": %d }
        }
      }]
    }]
  }]
}`, line)
	}

	parse := func(root string, line int) model.Finding {
		p, err := ParseSARIF(strings.NewReader(sarifAt(line)), ParseOptions{
			RepoRoot:   root,
			Extractors: map[string]AnchorExtractor{"zizmor": NewZizmorExtractor()},
		})
		if err != nil {
			t.Fatalf("ParseSARIF(line=%d) error: %v", line, err)
		}
		return p.Findings[0]
	}

	// Checkout moved from line 7 (before) to line 59 (after 25*2=50 padding lines + reordering)
	fCheckoutBefore := parse(rootBefore, 7)
	fCheckoutAfter := parse(rootAfter, 59)
	if fCheckoutBefore.PrimaryKey != fCheckoutAfter.PrimaryKey {
		t.Fatalf("Checkout PrimaryKey changed after shift/reorder: %q vs %q", fCheckoutBefore.PrimaryKey, fCheckoutAfter.PrimaryKey)
	}
	if fCheckoutBefore.DetailHash != fCheckoutAfter.DetailHash {
		t.Fatalf("Checkout DetailHash changed after shift/reorder: %q vs %q", fCheckoutBefore.DetailHash, fCheckoutAfter.DetailHash)
	}

	// Run Tests moved from line 9 (before) to line 57 (after)
	fTestsBefore := parse(rootBefore, 9)
	fTestsAfter := parse(rootAfter, 57)
	if fTestsBefore.PrimaryKey != fTestsAfter.PrimaryKey {
		t.Fatalf("Run Tests PrimaryKey changed after shift/reorder: %q vs %q", fTestsBefore.PrimaryKey, fTestsAfter.PrimaryKey)
	}
	if fTestsBefore.DetailHash != fTestsAfter.DetailHash {
		t.Fatalf("Run Tests DetailHash changed after shift/reorder: %q vs %q", fTestsBefore.DetailHash, fTestsAfter.DetailHash)
	}
}

func TestZizmorHostileAndEdgeCases(t *testing.T) {
	t.Run("pipe and newline in step name are sanitized", func(t *testing.T) {
		wf := `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: "deploy | prod\nstep"
        run: echo ok
`
		root := writeTempWorkflow(t, ".github/workflows/ci.yml", wf)
		ext := NewZizmorExtractor()
		res, matched, err := ext.ExtractAnchor(AnchorContext{
			Tool:     "zizmor",
			RuleID:   "test",
			File:     ".github/workflows/ci.yml",
			Span:     model.SourceSpan{StartLine: 6},
			RepoRoot: root,
		})
		if err != nil || !matched {
			t.Fatalf("ExtractAnchor() matched=%v err=%v", matched, err)
		}
		pk, err := model.NewPrimaryKey("zizmor", "test", ".github/workflows/ci.yml", res.Anchor)
		if err != nil {
			t.Fatalf("NewPrimaryKey() failed: %v", err)
		}
		if _, _, _, _, err := pk.Parse(); err != nil {
			t.Fatalf("PrimaryKey.Parse() failed: %v", err)
		}
		if strings.ContainsAny(res.Anchor, "|\r\n\x00") {
			t.Fatalf("Anchor %q contains forbidden characters", res.Anchor)
		}
	})

	t.Run("oversized workflow YAML fails closed", func(t *testing.T) {
		oversized := "on: push\n# " + strings.Repeat("a", int(MaxYAMLBytes)+64) + "\n"
		root := writeTempWorkflow(t, ".github/workflows/big.yml", oversized)
		ext := NewZizmorExtractor()
		_, _, err := ext.ExtractAnchor(AnchorContext{
			Tool:     "zizmor",
			RuleID:   "test",
			File:     ".github/workflows/big.yml",
			Span:     model.SourceSpan{StartLine: 1},
			RepoRoot: root,
		})
		if !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge for oversized workflow YAML, got %v", err)
		}
	})

	t.Run("symlink escaping RepoRoot fails closed", func(t *testing.T) {
		outsideDir := t.TempDir()
		outsideFile := filepath.Join(outsideDir, "secret.yml")
		if err := os.WriteFile(outsideFile, []byte("on: push\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		repoRoot := t.TempDir()
		wfDir := filepath.Join(repoRoot, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o755); err != nil {
			t.Fatal(err)
		}
		symlinkPath := filepath.Join(wfDir, "escape.yml")
		if err := os.Symlink(outsideFile, symlinkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks require elevated privileges on Windows: %v", err)
			}
			t.Fatal(err)
		}

		ext := NewZizmorExtractor()
		_, _, err := ext.ExtractAnchor(AnchorContext{
			Tool:     "zizmor",
			RuleID:   "test",
			File:     ".github/workflows/escape.yml",
			Span:     model.SourceSpan{StartLine: 1},
			RepoRoot: repoRoot,
		})
		if !errors.Is(err, ErrPathTraversal) {
			t.Fatalf("expected ErrPathTraversal for escaping symlink, got %v", err)
		}
	})
}

func writeTempWorkflow(t *testing.T, relPath, content string) string {
	t.Helper()
	root := t.TempDir()
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}
