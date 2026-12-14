package match

import (
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestMatchAllScenarios(t *testing.T) {
	t.Run("Stage S12: @v3 -> @v4 action version bump classifies as legacy-modified", func(t *testing.T) {
		fV4 := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/deploy.yml", "jobs.deploy.steps[actions/checkout]", "uses: actions/checkout@v4", model.SeverityMedium, 12)
		bV3 := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/deploy.yml", "jobs.deploy.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 1, "2026-01-01T00:00:00Z")

		res, err := MatchAll([]model.Finding{fV4}, RemappedFromEntries([]model.BaselineEntry{bV3}))
		if err != nil {
			t.Fatalf("MatchAll() unexpected error: %v", err)
		}
		if res.LegacyCount != 0 || res.LegacyModifiedCount != 1 || res.NewCount != 0 || res.UnconsumedTotalCount != 0 {
			t.Fatalf("unexpected counts: %+v", res)
		}
		rec := res.Records[0]
		if rec.Classification != model.ClassLegacyModified || rec.SeverityEscalated || rec.Blocking {
			t.Fatalf("unexpected record: %+v", rec)
		}
	})

	t.Run("Severity escalation on legacy-modified and ApplyPolicyBlocking", func(t *testing.T) {
		fHigh := makeTestFinding(t, "checkov", "CKV_AWS_1", "infra/iam.tf", "aws_iam_role.ci", `actions = ["*"]`, model.SeverityHigh, 20)
		bMed := makeTestBaselineEntry(t, "checkov", "CKV_AWS_1", "infra/iam.tf", "aws_iam_role.ci", `actions = ["s3:GetObject"]`, model.SeverityMedium, 1, "2026-01-01T00:00:00Z")

		res, err := MatchAll([]model.Finding{fHigh}, RemappedFromEntries([]model.BaselineEntry{bMed}))
		if err != nil {
			t.Fatalf("MatchAll() unexpected error: %v", err)
		}
		if res.LegacyModifiedCount != 1 || !res.Records[0].SeverityEscalated {
			t.Fatalf("expected legacy-modified with SeverityEscalated=true, got %+v", res.Records[0])
		}

		// Enforce mode with fail_on: high -> Blocking: true
		enforceRecs, enforceBlockCount, err := ApplyPolicyBlocking(res.Records, nil, model.ModeEnforce, model.SeverityHigh)
		if err != nil {
			t.Fatalf("ApplyPolicyBlocking(enforce) error: %v", err)
		}
		if enforceBlockCount != 1 || !enforceRecs[0].Blocking {
			t.Fatalf("expected Blocking=true in enforce mode, got count=%d rec=%+v", enforceBlockCount, enforceRecs[0])
		}

		// Warn and Shadow modes -> Blocking: false
		for _, mode := range []model.Mode{model.ModeWarn, model.ModeShadow} {
			recs, count, err := ApplyPolicyBlocking(res.Records, nil, mode, model.SeverityInfo)
			if err != nil {
				t.Fatalf("ApplyPolicyBlocking(%s) error: %v", mode, err)
			}
			if count != 0 || recs[0].Blocking {
				t.Fatalf("expected Blocking=false in %s mode, got count=%d rec=%+v", mode, count, recs[0])
			}
		}

		// Invalid mode fails closed
		if _, _, err := ApplyPolicyBlocking(res.Records, nil, model.Mode("bad"), model.SeverityHigh); err == nil {
			t.Fatal("expected error for invalid mode")
		}
	})

	t.Run("Reordering + partial modification yields 1 legacy + 1 legacy-modified + 0 new", func(t *testing.T) {
		b := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 2, "2026-01-01T00:00:00Z")

		// Swapped order: bumped @v4 appears earlier (line 5), unchanged @v3 appears later (line 25)
		fBumped := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v4", model.SeverityMedium, 5)
		fUnchanged := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 25)

		res, err := MatchAll([]model.Finding{fBumped, fUnchanged}, RemappedFromEntries([]model.BaselineEntry{b}))
		if err != nil {
			t.Fatalf("MatchAll() unexpected error: %v", err)
		}
		if res.LegacyCount != 1 || res.LegacyModifiedCount != 1 || res.NewCount != 0 || res.UnconsumedTotalCount != 0 {
			t.Fatalf("unexpected counts: %+v", res)
		}
	})

	t.Run("Stage S19 Case A: count 2 baseline vs 3 identical findings -> 2 legacy + 1 new", func(t *testing.T) {
		b := makeTestBaselineEntry(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 2, "2026-01-01T00:00:00Z")
		f1 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 10)
		f2 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 20)
		f3 := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 30)

		res, err := MatchAll([]model.Finding{f1, f2, f3}, RemappedFromEntries([]model.BaselineEntry{b}))
		if err != nil {
			t.Fatalf("MatchAll() unexpected error: %v", err)
		}
		if res.LegacyCount != 2 || res.LegacyModifiedCount != 0 || res.NewCount != 1 || res.UnconsumedTotalCount != 0 {
			t.Fatalf("unexpected counts: %+v", res)
		}
	})

	t.Run("Stage S19 Case B: count 2 baseline vs 3 findings (1 identical, 1 edited, 1 new)", func(t *testing.T) {
		b := makeTestBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 2, "2026-01-01T00:00:00Z")

		fSame := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", model.SeverityMedium, 10)
		fEdited := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v4", model.SeverityMedium, 20)
		fNew := makeTestFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v5", model.SeverityMedium, 30)

		res, err := MatchAll([]model.Finding{fNew, fEdited, fSame}, RemappedFromEntries([]model.BaselineEntry{b}))
		if err != nil {
			t.Fatalf("MatchAll() unexpected error: %v", err)
		}
		if res.LegacyCount != 1 || res.LegacyModifiedCount != 1 || res.NewCount != 1 || res.UnconsumedTotalCount != 0 {
			t.Fatalf("unexpected counts: %+v", res)
		}
	})

	t.Run("Multiplicity Deficit: count 3 baseline vs 1 finding -> 1 legacy + 2 unconsumed", func(t *testing.T) {
		b := makeTestBaselineEntry(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 3, "2026-01-01T00:00:00Z")
		f := makeTestFinding(t, "semgrep", "sqli", "db.go", "fn.Query", "db.Exec(q)", model.SeverityHigh, 10)

		res, err := MatchAll([]model.Finding{f}, RemappedFromEntries([]model.BaselineEntry{b}))
		if err != nil {
			t.Fatalf("MatchAll() unexpected error: %v", err)
		}
		if res.LegacyCount != 1 || res.UnconsumedTotalCount != 2 || len(res.UnconsumedBaseline) != 1 || res.UnconsumedBaseline[0].UnconsumedCount != 2 {
			t.Fatalf("unexpected deficit result: %+v", res)
		}
	})

	t.Run("Deterministic output ordering across shuffled inputs", func(t *testing.T) {
		b1 := makeTestBaselineEntry(t, "checkov", "CKV_1", "a.tf", "r.a", "a", model.SeverityHigh, 1, "2026-01-01T00:00:00Z")
		b2 := makeTestBaselineEntry(t, "zizmor", "Z_1", "b.yml", "j.b", "b", model.SeverityMedium, 1, "2026-01-01T00:00:00Z")

		f1 := makeTestFinding(t, "checkov", "CKV_1", "a.tf", "r.a", "a", model.SeverityHigh, 5)
		f2 := makeTestFinding(t, "zizmor", "Z_1", "b.yml", "j.b", "b-mod", model.SeverityMedium, 8)
		f3 := makeTestFinding(t, "gitleaks", "aws", ".env", "line:1", "hash", model.SeverityCritical, 1)

		rA, err := MatchAll([]model.Finding{f1, f2, f3}, RemappedFromEntries([]model.BaselineEntry{b1, b2}))
		if err != nil {
			t.Fatal(err)
		}
		rB, err := MatchAll([]model.Finding{f3, f1, f2}, RemappedFromEntries([]model.BaselineEntry{b2, b1}))
		if err != nil {
			t.Fatal(err)
		}

		if len(rA.Records) != len(rB.Records) {
			t.Fatalf("length mismatch: %d vs %d", len(rA.Records), len(rB.Records))
		}
		for i := range rA.Records {
			if rA.Records[i].Finding.PrimaryKey != rB.Records[i].Finding.PrimaryKey ||
				rA.Records[i].Classification != rB.Records[i].Classification {
				t.Fatalf("non-deterministic order at %d: %+v vs %+v", i, rA.Records[i], rB.Records[i])
			}
		}
	})
}
