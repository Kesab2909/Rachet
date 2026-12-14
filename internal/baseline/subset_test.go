package baseline

import (
	"errors"
	"slices"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func makeSubsetTestEntry(t *testing.T, tool, ruleID, file, anchor, snippet string, count int) model.BaselineEntry {
	t.Helper()
	pk, err := model.NewPrimaryKey(tool, ruleID, file, anchor)
	if err != nil {
		t.Fatal(err)
	}
	return model.BaselineEntry{
		PrimaryKey: pk,
		Tool:       tool,
		RuleID:     ruleID,
		File:       file,
		Anchor:     anchor,
		DetailHash: model.ComputeDetailHash(snippet),
		Count:      count,
		Severity:   model.SeverityMedium,
		FirstSeen:  "2026-01-01T00:00:00Z",
	}
}

func TestVerifyMonotonicSubsetScenarios(t *testing.T) {
	e1 := makeSubsetTestEntry(t, "checkov", "CKV_1", "infra/a.tf", "aws_s3_bucket.a", "acl = public", 1)
	e2 := makeSubsetTestEntry(t, "semgrep", "sqli", "pkg/db.go", "fn.Query", "db.Exec(q)", 3)
	e3 := makeSubsetTestEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]", "uses: actions/checkout@v3", 2)

	baseBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{e1, e2, e3})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unchanged baseline passes", func(t *testing.T) {
		res, err := VerifyMonotonicSubset(baseBF, baseBF, nil)
		if err != nil {
			t.Fatalf("VerifyMonotonicSubset() unexpected error: %v", err)
		}
		if !res.IsSubset || res.NetDelta != 0 || len(res.Violations) != 0 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("tightened baseline (removed 1 entry + reduced count 3->1) passes", func(t *testing.T) {
		e2Tight := e2
		e2Tight.Count = 1
		prBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{e2Tight, e3})
		if err != nil {
			t.Fatal(err)
		}

		res, err := VerifyMonotonicSubset(prBF, baseBF, nil)
		if err != nil {
			t.Fatalf("VerifyMonotonicSubset(tighten) unexpected error: %v", err)
		}
		if !res.IsSubset || res.NetDelta != -3 {
			t.Fatalf("expected IsSubset=true and NetDelta=-3, got %+v", res)
		}
		wantTightened := []model.PrimaryKey{e1.PrimaryKey, e2.PrimaryKey}
		if !slices.Equal(res.TightenedKeys, wantTightened) {
			t.Fatalf("TightenedKeys = %v, want %v", res.TightenedKeys, wantTightened)
		}
	})

	t.Run("legitimate legacy-modified DetailHash update passes", func(t *testing.T) {
		dhV4 := model.ComputeDetailHash("uses: actions/checkout@v4")
		e3Mod := e3
		e3Mod.DetailHash = dhV4
		prBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{e1, e2, e3Mod})
		if err != nil {
			t.Fatal(err)
		}

		records := []model.MatchRecord{
			{
				Finding: model.Finding{
					Tool: e3.Tool, RuleID: e3.RuleID, File: e3.File, Anchor: e3.Anchor,
					PrimaryKey: e3.PrimaryKey, DetailHash: dhV4, Severity: model.SeverityMedium,
					Message: "bumped", Span: model.SourceSpan{StartLine: 10},
				},
				Classification: model.ClassLegacyModified,
			},
		}
		allowed := AllowedModifiedHashesFromRecords(records)

		res, err := VerifyMonotonicSubset(prBF, baseBF, allowed)
		if err != nil {
			t.Fatalf("VerifyMonotonicSubset(legacy-modified) unexpected error: %v", err)
		}
		if !res.IsSubset || !slices.Equal(res.ModifiedDetailKeys, []model.PrimaryKey{e3.PrimaryKey}) {
			t.Fatalf("unexpected modified result: %+v", res)
		}
	})

	t.Run("hostile baseline edits fail closed", func(t *testing.T) {
		eNew := makeSubsetTestEntry(t, "gitleaks", "aws-key", ".env", "line:1", "secret", 1)
		e3Inflated := e3
		e3Inflated.Count = 3
		e2ForgedHash := e2
		e2ForgedHash.DetailHash = model.ComputeDetailHash("forged-snippet")

		tests := []struct {
			name       string
			entries    []model.BaselineEntry
			wantReason string
		}{
			{
				name:       "unapproved new PrimaryKey",
				entries:    []model.BaselineEntry{e1, e2, e3, eNew},
				wantReason: "unapproved_primary_key",
			},
			{
				name:       "inflated count 2 -> 3",
				entries:    []model.BaselineEntry{e1, e2, e3Inflated},
				wantReason: "count_inflated",
			},
			{
				name:       "unverified forged DetailHash",
				entries:    []model.BaselineEntry{e1, e2ForgedHash, e3},
				wantReason: "unverified_detail_hash",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				prBF, err := BuildBaseline("1.0.0", nil, tc.entries)
				if err != nil {
					t.Fatal(err)
				}
				res, err := VerifyMonotonicSubset(prBF, baseBF, nil)
				if !errors.Is(err, ErrBaselineNotSubset) {
					t.Fatalf("err = %v, want ErrBaselineNotSubset", err)
				}
				if ExitCodeForError(err) != model.ExitIntegrityFail {
					t.Fatalf("ExitCodeForError(err) = %v, want ExitIntegrityFail (2)", ExitCodeForError(err))
				}
				if res.IsSubset || len(res.Violations) != 1 || res.Violations[0].Reason != tc.wantReason {
					t.Fatalf("unexpected violations: %+v", res.Violations)
				}
			})
		}

		// Multiple simultaneous violations sorted deterministically
		prMulti, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{e1, e2ForgedHash, e3Inflated, eNew})
		if err != nil {
			t.Fatal(err)
		}
		resMulti, err := VerifyMonotonicSubset(prMulti, baseBF, nil)
		if !errors.Is(err, ErrBaselineNotSubset) || len(resMulti.Violations) != 3 {
			t.Fatalf("expected 3 violations, got err=%v violations=%+v", err, resMulti.Violations)
		}
		if resMulti.Violations[0].PrimaryKey != eNew.PrimaryKey ||
			resMulti.Violations[1].PrimaryKey != e2.PrimaryKey ||
			resMulti.Violations[2].PrimaryKey != e3.PrimaryKey {
			t.Fatalf("violations not deterministically sorted: %+v", resMulti.Violations)
		}
	})

	t.Run("tampered integrity_hash on either baseline fails closed", func(t *testing.T) {
		tamperedPR := baseBF
		tamperedPR.IntegrityHash = string(model.ComputeDetailHash("bad"))
		_, err := VerifyMonotonicSubset(tamperedPR, baseBF, nil)
		if !errors.Is(err, ErrBaselineIntegrityMismatch) || ExitCodeForError(err) != model.ExitIntegrityFail {
			t.Fatalf("tampered PR baseline err = %v, want ErrBaselineIntegrityMismatch", err)
		}

		tamperedBase := baseBF
		tamperedBase.IntegrityHash = string(model.ComputeDetailHash("bad"))
		_, err = VerifyMonotonicSubset(baseBF, tamperedBase, nil)
		if !errors.Is(err, ErrBaselineIntegrityMismatch) || ExitCodeForError(err) != model.ExitIntegrityFail {
			t.Fatalf("tampered merge-base baseline err = %v, want ErrBaselineIntegrityMismatch", err)
		}
	})
}
