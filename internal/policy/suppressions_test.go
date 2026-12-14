package policy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestAuditUnifiedDiffInlineAndIgnoreFiles(t *testing.T) {
	t.Run("Stage S14 inline directives across all 4 tools", func(t *testing.T) {
		diff := `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -10,0 +11,1 @@
+      - uses: actions/checkout@v4 # zizmor: ignore[unpinned-uses]
diff --git a/infra/s3.tf b/infra/s3.tf
--- a/infra/s3.tf
+++ b/infra/s3.tf
@@ -5,0 +6,1 @@
+  #checkov: skip=CKV_AWS_20
diff --git a/Dockerfile b/Dockerfile
--- a/Dockerfile
+++ b/Dockerfile
@@ -2,0 +3,1 @@
+# trivy:ignore:CVE-2024-9999
diff --git a/pkg/auth.go b/pkg/auth.go
--- a/pkg/auth.go
+++ b/pkg/auth.go
@@ -20,0 +21,2 @@
+const testTok = "x" // gitleaks:allow
+const other = "y" /* gitleaks:allow */
`
		res, err := AuditUnifiedDiff([]byte(diff), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 0})
		if err != nil {
			t.Fatalf("AuditUnifiedDiff() unexpected error: %v", err)
		}
		if res.NewCount != 5 || res.ExcessCount != 5 || !res.Blocking {
			t.Fatalf("unexpected audit result: %+v", res)
		}

		// Sorted by File ascending: .github/workflows/ci.yml, Dockerfile, infra/s3.tf, pkg/auth.go (21, 22)
		if res.Added[0].Kind != SuppressionZizmor || res.Added[0].Line != 11 || res.Added[0].File != ".github/workflows/ci.yml" {
			t.Fatalf("Added[0] = %+v", res.Added[0])
		}
		if res.Added[1].Kind != SuppressionTrivy || res.Added[1].Line != 3 {
			t.Fatalf("Added[1] = %+v", res.Added[1])
		}
		if res.Added[2].Kind != SuppressionCheckov || res.Added[2].Line != 6 {
			t.Fatalf("Added[2] = %+v", res.Added[2])
		}
		if res.Added[3].Kind != SuppressionGitleaks || res.Added[3].Line != 21 || res.Added[4].Kind != SuppressionGitleaks || res.Added[4].Line != 22 {
			t.Fatalf("Added[3..4] = %+v", res.Added[3:5])
		}
	})

	t.Run("ignore files count entries and ignore comments/blank lines", func(t *testing.T) {
		diff := `diff --git a/.trivyignore b/.trivyignore
--- a/.trivyignore
+++ b/.trivyignore
@@ -1,0 +2,4 @@
+# comment explaining ignore
+
+CVE-2024-0001
+
diff --git a/sub/.gitleaksignore b/sub/.gitleaksignore
--- a/sub/.gitleaksignore
+++ b/sub/.gitleaksignore
@@ -0,0 +1,1 @@
+sub/app.env:aws-access-key:12
`
		res1, err := AuditUnifiedDiff([]byte(diff), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 1})
		if err != nil {
			t.Fatal(err)
		}
		if res1.NewCount != 2 || res1.ExcessCount != 1 || !res1.Blocking {
			t.Fatalf("expected NewCount=2 Excess=1 Blocking=true, got %+v", res1)
		}
		if res1.Added[0].Kind != SuppressionIgnoreFile || res1.Added[0].Tool != "trivy" || res1.Added[0].Line != 4 {
			t.Fatalf("Added[0] = %+v", res1.Added[0])
		}
		if res1.Added[1].Kind != SuppressionIgnoreFile || res1.Added[1].Tool != "gitleaks" || res1.Added[1].File != "sub/.gitleaksignore" {
			t.Fatalf("Added[1] = %+v", res1.Added[1])
		}

		res2, err := AuditUnifiedDiff([]byte(diff), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 2})
		if err != nil {
			t.Fatal(err)
		}
		if res2.Blocking || res2.ExcessCount != 0 {
			t.Fatalf("expected non-blocking when NewCount <= MaxNew, got %+v", res2)
		}
	})

	t.Run("mode ladder and removed lines", func(t *testing.T) {
		diff := `diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -5,1 +5,0 @@
-      - uses: actions/checkout@v4 # zizmor: ignore[unpinned-uses]
`
		resRemoved, err := AuditUnifiedDiff([]byte(diff), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 0})
		if err != nil {
			t.Fatal(err)
		}
		if resRemoved.NewCount != 0 || resRemoved.Blocking {
			t.Fatalf("removed suppression should not trigger: %+v", resRemoved)
		}

		addDiff := `+++ b/a.yml
@@ -1,0 +1,2 @@
+# zizmor: ignore[a]
+# zizmor: ignore[b]
`
		for _, mode := range []model.Mode{model.ModeShadow, model.ModeWarn} {
			res, err := AuditUnifiedDiff([]byte(addDiff), SuppressionsPolicy{Mode: mode, MaxNew: 0})
			if err != nil {
				t.Fatal(err)
			}
			if res.NewCount != 2 || res.Blocking {
				t.Fatalf("mode %s should not block: %+v", mode, res)
			}
		}
	})
}

func TestAuditRepoSuppressionsRealGit(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "repo")
	runTestGit(t, "", "init", "--initial-branch=main", dir)
	runTestGit(t, dir, "config", "user.email", "test@example.com")
	runTestGit(t, dir, "config", "user.name", "Test")

	wfPath := filepath.Join(dir, ".github", "workflows", "ci.yml")
	if err := os.MkdirAll(filepath.Dir(wfPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wfPath, []byte("on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, dir, "add", ".")
	runTestGit(t, dir, "commit", "-m", "base")
	baseSHA := strings.TrimSpace(runTestGit(t, dir, "rev-parse", "HEAD"))

	runTestGit(t, dir, "checkout", "-b", "feature/suppress")
	if err := os.WriteFile(wfPath, []byte("on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4 # zizmor: ignore[artipacked]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, dir, "add", ".")
	runTestGit(t, dir, "commit", "-m", "add suppression")
	headSHA := strings.TrimSpace(runTestGit(t, dir, "rev-parse", "HEAD"))

	repo, err := gitctx.OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}

	res, err := AuditRepoSuppressions(ctx, repo, baseSHA, headSHA, SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 0})
	if err != nil {
		t.Fatalf("AuditRepoSuppressions() error: %v", err)
	}
	if res.NewCount != 1 || !res.Blocking || res.Added[0].File != ".github/workflows/ci.yml" || res.Added[0].Line != 6 {
		t.Fatalf("unexpected AuditRepoSuppressions result: %+v", res)
	}
}

func TestAuditUnifiedDiffHostileInputs(t *testing.T) {
	traversalDiff := "+++ b/../../etc/passwd\n@@ -1,0 +1,1 @@\n+# zizmor: ignore\n"
	if _, err := AuditUnifiedDiff([]byte(traversalDiff), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 0}); !errors.Is(err, ingest.ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal, got %v", err)
	}

	oversized := "+++ b/a.yml\n@@ -1,0 +1,1 @@\n+" + strings.Repeat("a", 256)
	if _, err := auditUnifiedDiffBounded([]byte(oversized), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 0}, 64); !errors.Is(err, ingest.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	ctrlDiff := "+++ b/a.yml\n@@ -1,0 +1,1 @@\n+# zizmor: ignore[bad\x00\x1b]\n"
	res, err := AuditUnifiedDiff([]byte(ctrlDiff), SuppressionsPolicy{Mode: model.ModeEnforce, MaxNew: 0})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(res.Added[0].Directive, "\x00\x1b") {
		t.Fatalf("Directive still contains control chars: %q", res.Added[0].Directive)
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}
