package baseline

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestMigrationMapRoundTripAndFailClosed(t *testing.T) {
	oldPK1, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[old-1]")
	oldPK2, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[old-2]")
	newPK, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[new]")

	mm, err := BuildMigrationMap("1.0.0", []MigrationMapping{
		{
			OldPrimaryKeys: []model.PrimaryKey{oldPK2, oldPK1},
			NewPrimaryKey:  newPK,
			ConservedCount: 2,
			Reason:         "step consolidation",
		},
	})
	if err != nil {
		t.Fatalf("BuildMigrationMap() error: %v", err)
	}

	raw, err := MarshalMigrationMap(mm)
	if err != nil {
		t.Fatalf("MarshalMigrationMap() error: %v", err)
	}
	parsed, err := ParseAndVerifyMigrationMap(raw, 0)
	if err != nil {
		t.Fatalf("ParseAndVerifyMigrationMap() error: %v", err)
	}
	if parsed.IntegrityHash != mm.IntegrityHash || parsed.Mappings[0].OldPrimaryKeys[0] != oldPK1 {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	// Fail-closed verification checks
	badCases := []struct {
		name    string
		raw     func() []byte
		wantErr error
	}{
		{
			name: "tampered integrity_hash",
			raw: func() []byte {
				c := parsed
				c.IntegrityHash = string(model.ComputeDetailHash("tampered"))
				b, _ := json.Marshal(c)
				return b
			},
			wantErr: ErrMigrationMapIntegrityMismatch,
		},
		{
			name: "wrong schema_version",
			raw: func() []byte {
				c := parsed
				c.SchemaVersion = "99"
				b, _ := json.Marshal(c)
				return b
			},
			wantErr: ErrInvalidMigrationMap,
		},
		{
			name: "unknown JSON field",
			raw: func() []byte {
				b, _ := json.Marshal(parsed)
				return append([]byte(`{"evil":true,`), b[1:]...)
			},
			wantErr: ErrInvalidMigrationMap,
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAndVerifyMigrationMap(tc.raw(), 0)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if ExitCodeForError(err) != model.ExitIntegrityFail {
				t.Fatalf("ExitCodeForError = %v, want ExitIntegrityFail (2)", ExitCodeForError(err))
			}
		})
	}

	// Duplicate old_primary_keys across two mappings fails closed
	newPK2, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[new-2]")
	if _, err := BuildMigrationMap("1.0.0", []MigrationMapping{
		{OldPrimaryKeys: []model.PrimaryKey{oldPK1}, NewPrimaryKey: newPK, ConservedCount: 1},
		{OldPrimaryKeys: []model.PrimaryKey{oldPK1}, NewPrimaryKey: newPK2, ConservedCount: 1},
	}); !errors.Is(err, ErrInvalidMigrationMap) {
		t.Fatalf("expected ErrInvalidMigrationMap for duplicate old_primary_key, got %v", err)
	}

	// Self-mapping old == new fails closed
	if _, err := BuildMigrationMap("1.0.0", []MigrationMapping{
		{OldPrimaryKeys: []model.PrimaryKey{oldPK1}, NewPrimaryKey: oldPK1, ConservedCount: 1},
	}); !errors.Is(err, ErrInvalidMigrationMap) {
		t.Fatalf("expected ErrInvalidMigrationMap for self-mapping, got %v", err)
	}
}

func TestTwoStepRebaseMigrationWorkflow(t *testing.T) {
	oldEntry := makeSubsetTestEntry(t, "zizmor", "unpinned-uses", ".github/workflows/deploy.yml", "jobs.deploy.steps[old]", "uses: actions/checkout@v3", 2)
	newEntry := makeSubsetTestEntry(t, "zizmor", "unpinned-uses", ".github/workflows/deploy.yml", "jobs.deploy.steps[new]", "uses: actions/checkout@v3", 2)

	mergeBaseBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{oldEntry})
	if err != nil {
		t.Fatal(err)
	}
	prBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{newEntry})
	if err != nil {
		t.Fatal(err)
	}

	// Without target-branch migration-map.json, PR fails subset check (Invariant 2)
	if _, err := VerifyMonotonicSubset(prBF, mergeBaseBF, nil); !errors.Is(err, ErrBaselineNotSubset) {
		t.Fatalf("expected ErrBaselineNotSubset without migration map, got %v", err)
	}

	// Step 1: Generate migration-map.json via GenerateRebaseMap
	mm, err := GenerateRebaseMap("1.0.0", mergeBaseBF, map[model.PrimaryKey]model.PrimaryKey{
		oldEntry.PrimaryKey: newEntry.PrimaryKey,
	}, "renamed deploy step")
	if err != nil {
		t.Fatalf("GenerateRebaseMap() error: %v", err)
	}

	// Step 2: Apply target-branch migration-map.json and verify subset check passes
	migratedBase, err := ApplyTargetMigrationMap(mergeBaseBF, mm)
	if err != nil {
		t.Fatalf("ApplyTargetMigrationMap() error: %v", err)
	}
	res, err := VerifyMonotonicSubset(prBF, migratedBase, nil)
	if err != nil {
		t.Fatalf("VerifyMonotonicSubset(migrated) unexpected error: %v", err)
	}
	if !res.IsSubset || res.NetDelta != 0 {
		t.Fatalf("unexpected subset result after migration: %+v", res)
	}
}

func TestManyToOneScannerUpgradeAndCountConservation(t *testing.T) {
	old1 := makeSubsetTestEntry(t, "semgrep", "rule-old-1", "pkg/app.go", "fn.A", "snippet-shared", 1)
	old2 := makeSubsetTestEntry(t, "semgrep", "rule-old-2", "pkg/app.go", "fn.A", "snippet-shared", 2)
	removed := makeSubsetTestEntry(t, "semgrep", "rule-removed", "pkg/legacy.go", "fn.Old", "old-only", 1)

	baseBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{old1, old2, removed})
	if err != nil {
		t.Fatal(err)
	}

	newPK, _ := model.NewPrimaryKey("semgrep", "rule-new", "pkg/app.go", "fn.A")
	newFindings := []model.Finding{
		{
			Tool: "semgrep", RuleID: "rule-new", File: "pkg/app.go", Anchor: "fn.A",
			PrimaryKey: newPK, DetailHash: model.ComputeDetailHash("snippet-shared"),
			Severity: model.SeverityHigh, Message: "consolidated", Span: model.SourceSpan{StartLine: 10},
		},
	}

	mm, report, err := GenerateMigrationMapFromSARIF("1.0.0", baseBF, newFindings)
	if err != nil {
		t.Fatalf("GenerateMigrationMapFromSARIF() error: %v", err)
	}
	if report.MappedCount != 3 || len(report.UnmappedEntries) != 1 || report.UnmappedEntries[0].RuleID != "rule-removed" {
		t.Fatalf("unexpected migration report: %+v", report)
	}
	if len(mm.Mappings) != 1 || mm.Mappings[0].NewPrimaryKey != newPK || mm.Mappings[0].ConservedCount != 3 {
		t.Fatalf("unexpected migration mappings: %+v", mm.Mappings)
	}

	migrated, err := ApplyTargetMigrationMap(baseBF, mm)
	if err != nil {
		t.Fatalf("ApplyTargetMigrationMap() error: %v", err)
	}
	if migrated.EntryCount != 2 {
		t.Fatalf("migrated EntryCount = %d, want 2 (rule-new + rule-removed)", migrated.EntryCount)
	}

	// Count conservation guard: inflated ConservedCount fails closed
	badMM, err := BuildMigrationMap("1.0.0", []MigrationMapping{
		{
			OldPrimaryKeys: []model.PrimaryKey{old1.PrimaryKey, old2.PrimaryKey},
			NewPrimaryKey:  newPK,
			ConservedCount: 99,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ApplyTargetMigrationMap(baseBF, badMM)
	if !errors.Is(err, ErrMigrationCountMismatch) || ExitCodeForError(err) != model.ExitIntegrityFail {
		t.Fatalf("expected ErrMigrationCountMismatch (Exit 2), got %v", err)
	}
}
