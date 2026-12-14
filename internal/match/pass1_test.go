package match

import (
	"slices"
	"testing"

	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
)

func makeTestFinding(t *testing.T, tool, ruleID, file, anchor, snippet string, sev model.Severity, line int) model.Finding {
	t.Helper()
	pk, err := model.NewPrimaryKey(tool, ruleID, file, anchor)
	if err != nil {
		t.Fatal(err)
	}
	f := model.Finding{
		Tool:       tool,
		RuleID:     ruleID,
		File:       file,
		Anchor:     anchor,
		PrimaryKey: pk,
		DetailHash: model.ComputeDetailHash(snippet),
		Severity:   sev,
		Message:    "msg-" + ruleID,
		Span:       model.SourceSpan{StartLine: line},
	}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	return f
}

func makeTestBaselineEntry(t *testing.T, tool, ruleID, file, anchor, snippet string, sev model.Severity, count int, firstSeen string) model.BaselineEntry {
	t.Helper()
	pk, err := model.NewPrimaryKey(tool, ruleID, file, anchor)
	if err != nil {
		t.Fatal(err)
	}
	e := model.BaselineEntry{
		PrimaryKey: pk,
		Tool:       tool,
		RuleID:     ruleID,
		File:       file,
		Anchor:     anchor,
		DetailHash: model.ComputeDetailHash(snippet),
		Count:      count,
		Severity:   sev,
		FirstSeen:  firstSeen,
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRunPass1Scenarios(t *testing.T) {
	t.Run("exact multi-tool match leaves zero remaining capacity", func(t *testing.T) {
		f1 := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 10)
		f2 := makeTestFinding(t, "checkov", "CKV_AWS_1", "infra/s3.tf", "aws_s3_bucket.logs", "resource \"aws_s3_bucket\" \"logs\" {}", model.SeverityHigh, 5)

		b1 := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 1, "2026-01-01T00:00:00Z")
		b2 := makeTestBaselineEntry(t, "checkov", "CKV_AWS_1", "infra/s3.tf", "aws_s3_bucket.logs", "resource \"aws_s3_bucket\" \"logs\" {}", model.SeverityHigh, 1, "2026-01-01T00:00:00Z")

		res, err := RunPass1([]model.Finding{f1, f2}, RemappedFromEntries([]model.BaselineEntry{b1, b2}))
		if err != nil {
			t.Fatalf("RunPass1() unexpected error: %v", err)
		}
		if res.TotalBaselineCount != 2 || res.Pass1MatchedCount != 2 {
			t.Fatalf("unexpected counts: total=%d matched=%d", res.TotalBaselineCount, res.Pass1MatchedCount)
		}
		if len(res.UnmatchedFindings) != 0 || len(res.RemainingByPrimaryKey) != 0 {
			t.Fatalf("expected zero unmatched/remaining, got unmatched=%d remaining=%d", len(res.UnmatchedFindings), len(res.RemainingByPrimaryKey))
		}
		for _, rec := range res.MatchedRecords {
			if rec.Classification != model.ClassLegacy || rec.Blocking || rec.BaselineEntry == nil {
				t.Fatalf("unexpected match record: %+v", rec)
			}
		}
	})

	t.Run("multiplicity exhaustion: count 2 baseline vs 3 identical findings", func(t *testing.T) {
		f1 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 10)
		f2 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 20)
		f3 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 30)

		b := makeTestBaselineEntry(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 2, "2026-01-01T00:00:00Z")

		res, err := RunPass1([]model.Finding{f3, f1, f2}, RemappedFromEntries([]model.BaselineEntry{b}))
		if err != nil {
			t.Fatalf("RunPass1() unexpected error: %v", err)
		}
		if res.Pass1MatchedCount != 2 || len(res.UnmatchedFindings) != 1 {
			t.Fatalf("matched=%d unmatched=%d, want 2 and 1", res.Pass1MatchedCount, len(res.UnmatchedFindings))
		}
		if res.UnmatchedFindings[0].Span.StartLine != 30 {
			t.Fatalf("expected 3rd finding (line 30) to remain unmatched, got line %d", res.UnmatchedFindings[0].Span.StartLine)
		}
		if len(res.RemainingByPrimaryKey) != 0 {
			t.Fatalf("expected RemainingByPrimaryKey empty, got %+v", res.RemainingByPrimaryKey)
		}
	})

	t.Run("partial consumption: count 3 baseline vs 1 finding", func(t *testing.T) {
		f1 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 10)
		b := makeTestBaselineEntry(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 3, "2026-01-01T00:00:00Z")

		res, err := RunPass1([]model.Finding{f1}, RemappedFromEntries([]model.BaselineEntry{b}))
		if err != nil {
			t.Fatalf("RunPass1() unexpected error: %v", err)
		}
		if res.Pass1MatchedCount != 1 {
			t.Fatalf("Pass1MatchedCount = %d, want 1", res.Pass1MatchedCount)
		}
		rem := res.RemainingByPrimaryKey[b.PrimaryKey]
		if len(rem) != 1 || rem[0].RemainingCount != 2 {
			t.Fatalf("unexpected remaining capacity: %+v", rem)
		}
	})

	t.Run("same PrimaryKey different DetailHash (@v3 vs @v4) deferred to Pass 2", func(t *testing.T) {
		fV4 := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v4", model.SeverityMedium, 10)
		bV3 := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 1, "2026-01-01T00:00:00Z")

		res, err := RunPass1([]model.Finding{fV4}, RemappedFromEntries([]model.BaselineEntry{bV3}))
		if err != nil {
			t.Fatalf("RunPass1() unexpected error: %v", err)
		}
		if res.Pass1MatchedCount != 0 || len(res.UnmatchedFindings) != 1 {
			t.Fatalf("expected 0 matched and 1 unmatched, got %d and %d", res.Pass1MatchedCount, len(res.UnmatchedFindings))
		}
		rem := res.RemainingByPrimaryKey[bV3.PrimaryKey]
		if len(rem) != 1 || rem[0].RemainingCount != 1 {
			t.Fatalf("expected remaining baseline slot with count 1, got %+v", rem)
		}
	})

	t.Run("renamed entry lineage and duplicate entry merge", func(t *testing.T) {
		origPK, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/old.yml", "jobs.build.steps[actions/checkout]")
		newFinding := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/new.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 12)

		remappedEntry := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/new.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 1, "2026-02-01T00:00:00Z")
		dupEarlier := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/new.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 2, "2026-01-01T00:00:00Z")

		poolInput := []gitctx.RemappedBaselineEntry{
			{
				Entry:              remappedEntry,
				WasRenamed:         true,
				OriginalFile:       ".github/workflows/old.yml",
				OriginalPrimaryKey: origPK,
			},
			{
				Entry:      dupEarlier,
				WasRenamed: false,
			},
		}

		res, err := RunPass1([]model.Finding{newFinding}, poolInput)
		if err != nil {
			t.Fatalf("RunPass1() unexpected error: %v", err)
		}
		if res.TotalBaselineCount != 3 || res.Pass1MatchedCount != 1 {
			t.Fatalf("unexpected counts: total=%d matched=%d", res.TotalBaselineCount, res.Pass1MatchedCount)
		}
		rem := res.RemainingByPrimaryKey[newFinding.PrimaryKey]
		if len(rem) != 1 || rem[0].RemainingCount != 2 || !rem[0].WasRenamed || rem[0].OriginalPrimaryKey != origPK {
			t.Fatalf("unexpected merged renamed slot: %+v", rem)
		}
		if rem[0].Entry.FirstSeen != "2026-01-01T00:00:00Z" {
			t.Fatalf("expected earliest FirstSeen preserved, got %q", rem[0].Entry.FirstSeen)
		}
	})
}

func TestRunPass1ImmutabilityAndFailClosedValidation(t *testing.T) {
	f1 := makeTestFinding(t, "zizmor", "b-rule", "b.yml", "a", "s", model.SeverityLow, 1)
	f2 := makeTestFinding(t, "checkov", "a-rule", "a.tf", "a", "s", model.SeverityHigh, 1)
	findingsOrig := []model.Finding{f1, f2}
	findingsSnapshot := slices.Clone(findingsOrig)

	b1 := makeTestBaselineEntry(t, "zizmor", "b-rule", "b.yml", "a", "s", model.SeverityLow, 1, "2026-01-01T00:00:00Z")
	baselineOrig := RemappedFromEntries([]model.BaselineEntry{b1})

	if _, err := RunPass1(findingsOrig, baselineOrig); err != nil {
		t.Fatalf("RunPass1() unexpected error: %v", err)
	}
	if !slices.Equal(findingsOrig, findingsSnapshot) {
		t.Fatal("RunPass1 mutated caller findings slice")
	}

	// Invalid finding fails closed
	badFinding := f1
	badFinding.Severity = model.Severity("bogus")
	if _, err := RunPass1([]model.Finding{badFinding}, baselineOrig); err == nil {
		t.Fatal("expected error for invalid finding, got nil")
	}

	// Invalid baseline entry fails closed
	badBaseline := b1
	badBaseline.Count = 0
	if _, err := RunPass1([]model.Finding{f1}, RemappedFromEntries([]model.BaselineEntry{badBaseline})); err == nil {
		t.Fatal("expected error for invalid baseline entry, got nil")
	}
}
