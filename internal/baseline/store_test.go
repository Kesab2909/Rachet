package baseline

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

func TestBuildMarshalAndVerifyRoundTrip(t *testing.T) {
	t.Run("empty baseline round-trip", func(t *testing.T) {
		bf, err := BuildBaseline("1.0.0", nil, nil)
		if err != nil {
			t.Fatalf("BuildBaseline(empty) error: %v", err)
		}
		if bf.SchemaVersion != CurrentSchemaVersion || bf.EntryCount != 0 || len(bf.Entries) != 0 {
			t.Fatalf("unexpected empty baseline: %+v", bf)
		}

		raw, err := MarshalBaseline(bf)
		if err != nil {
			t.Fatalf("MarshalBaseline(empty) error: %v", err)
		}
		if !strings.Contains(string(raw), `"entries": []`) {
			t.Fatalf("expected JSON empty array for entries, got:\n%s", string(raw))
		}

		decoded, err := ParseAndVerifyBaseline(raw, 0)
		if err != nil {
			t.Fatalf("ParseAndVerifyBaseline(empty) error: %v", err)
		}
		if decoded.IntegrityHash != bf.IntegrityHash {
			t.Fatalf("integrity hash mismatch: %q vs %q", decoded.IntegrityHash, bf.IntegrityHash)
		}
	})

	t.Run("multi-entry round-trip and ReadBaselineFile", func(t *testing.T) {
		pk1, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build.steps[actions/checkout]")
		pk2, _ := model.NewPrimaryKey("checkov", "CKV_AWS_1", "infra/s3.tf", "aws_s3_bucket.logs")
		dh := model.ComputeDetailHash("uses: actions/checkout@v3")

		e1 := model.BaselineEntry{
			PrimaryKey: pk1, Tool: "zizmor", RuleID: "unpinned-uses", File: ".github/workflows/ci.yml", Anchor: "jobs.build.steps[actions/checkout]",
			DetailHash: dh, Count: 2, Severity: model.SeverityMedium, FirstSeen: "2026-01-01T00:00:00Z",
		}
		e2 := model.BaselineEntry{
			PrimaryKey: pk2, Tool: "checkov", RuleID: "CKV_AWS_1", File: "infra/s3.tf", Anchor: "aws_s3_bucket.logs",
			DetailHash: dh, Count: 1, Severity: model.SeverityHigh, FirstSeen: "2026-01-01T00:00:00Z",
		}

		// Pass unsorted [e1, e2]; BuildBaseline must sort deterministically (checkov < zizmor).
		bf, err := BuildBaseline("1.2.3", map[string]string{"zizmor": "1.11.0"}, []model.BaselineEntry{e1, e2})
		if err != nil {
			t.Fatalf("BuildBaseline() error: %v", err)
		}
		if bf.Entries[0].Tool != "checkov" || bf.Entries[1].Tool != "zizmor" {
			t.Fatalf("expected sorted entries [checkov, zizmor], got [%s, %s]", bf.Entries[0].Tool, bf.Entries[1].Tool)
		}

		raw, err := MarshalBaseline(bf)
		if err != nil {
			t.Fatalf("MarshalBaseline() error: %v", err)
		}

		path := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		readBF, err := ReadBaselineFile(path, ingest.DefaultMaxSARIFBytes)
		if err != nil {
			t.Fatalf("ReadBaselineFile() error: %v", err)
		}
		if readBF.EntryCount != 2 || readBF.IntegrityHash != bf.IntegrityHash {
			t.Fatalf("ReadBaselineFile mismatch: %+v", readBF)
		}
	})
}

func TestEntriesFromFindings(t *testing.T) {
	pk1, _ := model.NewPrimaryKey("semgrep", "sqli", "db.go", "fn.Query")
	pk2, _ := model.NewPrimaryKey("checkov", "CKV_1", "main.tf", "aws_s3_bucket.b")
	dh := model.ComputeDetailHash("db.Exec(q)")

	findings := []model.Finding{
		{
			Tool: "semgrep", RuleID: "sqli", File: "db.go", Anchor: "fn.Query",
			PrimaryKey: pk1, DetailHash: dh, Severity: model.SeverityMedium, Message: "sqli",
			Span: model.SourceSpan{StartLine: 10},
		},
		{
			Tool: "semgrep", RuleID: "sqli", File: "db.go", Anchor: "fn.Query",
			PrimaryKey: pk1, DetailHash: dh, Severity: model.SeverityHigh, Message: "sqli",
			Span: model.SourceSpan{StartLine: 20}, WeakAnchor: true,
		},
		{
			Tool: "checkov", RuleID: "CKV_1", File: "main.tf", Anchor: "aws_s3_bucket.b",
			PrimaryKey: pk2, DetailHash: dh, Severity: model.SeverityLow, Message: "s3",
			Span: model.SourceSpan{StartLine: 5},
		},
	}

	entries, err := EntriesFromFindings(findings, "2026-02-01T12:00:00Z")
	if err != nil {
		t.Fatalf("EntriesFromFindings() error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	if entries[0].Tool != "checkov" || entries[1].Tool != "semgrep" {
		t.Fatalf("unexpected sort order: %+v", entries)
	}
	if entries[1].Count != 2 || entries[1].Severity != model.SeverityHigh || !entries[1].WeakAnchor {
		t.Fatalf("unexpected grouped entry: %+v", entries[1])
	}
}

func TestTamperDetectionAndFailClosedVerification(t *testing.T) {
	pk1, _ := model.NewPrimaryKey("checkov", "CKV_1", "a.tf", "aws_s3_bucket.a")
	pk2, _ := model.NewPrimaryKey("zizmor", "unpinned-uses", "b.yml", "jobs.build")
	dh1 := model.ComputeDetailHash("snippet1")
	dh2 := model.ComputeDetailHash("snippet2")

	e1 := model.BaselineEntry{
		PrimaryKey: pk1, Tool: "checkov", RuleID: "CKV_1", File: "a.tf", Anchor: "aws_s3_bucket.a",
		DetailHash: dh1, Count: 2, Severity: model.SeverityHigh, FirstSeen: "2026-01-01T00:00:00Z",
	}
	e2 := model.BaselineEntry{
		PrimaryKey: pk2, Tool: "zizmor", RuleID: "unpinned-uses", File: "b.yml", Anchor: "jobs.build",
		DetailHash: dh2, Count: 1, Severity: model.SeverityMedium, FirstSeen: "2026-01-01T00:00:00Z",
	}

	validBF, err := BuildBaseline("1.0.0", nil, []model.BaselineEntry{e1, e2})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		mutate  func(*BaselineFile) []byte
		wantErr error
	}{
		{
			name: "tampered count without updating integrity_hash",
			mutate: func(bf *BaselineFile) []byte {
				bf.Entries[0].Count = 3
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrBaselineIntegrityMismatch,
		},
		{
			name: "tampered detail_hash",
			mutate: func(bf *BaselineFile) []byte {
				bf.Entries[0].DetailHash = model.ComputeDetailHash("other")
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrBaselineIntegrityMismatch,
		},
		{
			name: "tampered primary_key and file",
			mutate: func(bf *BaselineFile) []byte {
				newPK, _ := model.NewPrimaryKey("checkov", "CKV_1", "tampered.tf", "aws_s3_bucket.a")
				bf.Entries[0].File = "tampered.tf"
				bf.Entries[0].PrimaryKey = newPK
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrBaselineIntegrityMismatch,
		},
		{
			name: "tampered first_seen",
			mutate: func(bf *BaselineFile) []byte {
				bf.Entries[0].FirstSeen = "2026-06-01T00:00:00Z"
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrBaselineIntegrityMismatch,
		},
		{
			name: "tampered entry_count",
			mutate: func(bf *BaselineFile) []byte {
				bf.EntryCount = 99
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrBaselineIntegrityMismatch,
		},
		{
			name: "unknown schema_version 1",
			mutate: func(bf *BaselineFile) []byte {
				bf.SchemaVersion = "1"
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrUnknownBaselineSchema,
		},
		{
			name: "unknown schema_version 3",
			mutate: func(bf *BaselineFile) []byte {
				bf.SchemaVersion = "3"
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrUnknownBaselineSchema,
		},
		{
			name: "empty schema_version",
			mutate: func(bf *BaselineFile) []byte {
				bf.SchemaVersion = ""
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrUnknownBaselineSchema,
		},
		{
			name: "unsorted entries",
			mutate: func(bf *BaselineFile) []byte {
				bf.Entries[0], bf.Entries[1] = bf.Entries[1], bf.Entries[0]
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrInvalidBaseline,
		},
		{
			name: "duplicate (PrimaryKey, DetailHash) entries",
			mutate: func(bf *BaselineFile) []byte {
				bf.Entries[1] = bf.Entries[0]
				b, _ := json.Marshal(bf)
				return b
			},
			wantErr: ErrInvalidBaseline,
		},
		{
			name: "unknown JSON field injection",
			mutate: func(bf *BaselineFile) []byte {
				b, _ := json.Marshal(bf)
				return append([]byte(`{"evil":true,`), b[1:]...)
			},
			wantErr: ErrInvalidBaseline,
		},
		{
			name: "trailing JSON token",
			mutate: func(bf *BaselineFile) []byte {
				b, _ := json.Marshal(bf)
				return append(b, []byte(`{"extra":1}`)...)
			},
			wantErr: ErrInvalidBaseline,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clone := validBF
			clone.Entries = append([]model.BaselineEntry(nil), validBF.Entries...)
			raw := tc.mutate(&clone)

			_, err := ParseAndVerifyBaseline(raw, 0)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseAndVerifyBaseline() err = %v, want %v", err, tc.wantErr)
			}
			if gotExit := ExitCodeForError(err); gotExit != model.ExitIntegrityFail {
				t.Fatalf("ExitCodeForError(err) = %v, want ExitIntegrityFail (2)", gotExit)
			}
		})
	}

	// Oversized payload rejected before JSON decoding
	validBytes, err := MarshalBaseline(validBF)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAndVerifyBaseline(validBytes, 16); !errors.Is(err, ingest.ErrPayloadTooLarge) {
		t.Fatalf("oversized payload err = %v, want ErrPayloadTooLarge", err)
	} else if ExitCodeForError(err) != model.ExitIntegrityFail {
		t.Fatalf("ExitCodeForError(oversized) = %v, want ExitIntegrityFail (2)", ExitCodeForError(err))
	}
}
