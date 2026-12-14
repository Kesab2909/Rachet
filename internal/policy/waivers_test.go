package policy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kesab2909/ratchet/internal/model"
)

func TestParseWaiversValidAndFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 15, 18, 30, 0, 0, time.UTC)
	pk := "zizmor|unpinned-uses|.github/workflows/ci.yml|jobs.build.steps[actions/checkout]"
	dh := string(model.ComputeDetailHash("uses: actions/checkout@v3"))

	validYAML := `
version: 1
waivers:
  - primary_key: "` + pk + `"
    detail_hash: "` + dh + `"
    count: 2
    owner: "@security-team"
    ticket: "SEC-1042"
    reason: "Pinned in follow-up PR"
    issued_on: "2026-12-01"
    expires_on: "2026-12-29"
  - primary_key: "` + pk + `"
    owner: "@platform"
    ticket: "SEC-1043"
    reason: "Wildcard waiver"
    expires_on: "2027-01-10"
`
	wf, err := ParseWaivers([]byte(validYAML), now)
	if err != nil {
		t.Fatalf("ParseWaivers(valid) unexpected error: %v", err)
	}
	if wf.Version != 1 || len(wf.Waivers) != 2 {
		t.Fatalf("unexpected WaiversFile: %+v", wf)
	}
	if wf.Waivers[0].Count != 2 || wf.Waivers[1].Count != 1 {
		t.Fatalf("unexpected counts: %d, %d", wf.Waivers[0].Count, wf.Waivers[1].Count)
	}

	h1, err := wf.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := wf.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.ParseDetailHash(h1); err != nil || h1 != h2 {
		t.Fatalf("CanonicalHash() invalid or non-deterministic: %q vs %q (%v)", h1, h2, err)
	}

	// Fail-closed cases
	badCases := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name:    "unknown YAML key",
			yaml:    "version: 1\nunknown_key: true\nwaivers: []\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "missing owner",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    ticket: SEC-1\n    reason: r\n    expires_on: \"2026-12-20\"\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "missing ticket",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    owner: \"@sec\"\n    reason: r\n    expires_on: \"2026-12-20\"\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "missing reason",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    owner: \"@sec\"\n    ticket: SEC-1\n    expires_on: \"2026-12-20\"\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "missing expires_on",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    owner: \"@sec\"\n    ticket: SEC-1\n    reason: r\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "invalid primary_key",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"bad\"\n    owner: \"@sec\"\n    ticket: SEC-1\n    reason: r\n    expires_on: \"2026-12-20\"\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "count zero rejected",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    count: 0\n    owner: \"@sec\"\n    ticket: SEC-1\n    reason: r\n    expires_on: \"2026-12-20\"\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "issued_on > expires_on rejected",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    owner: \"@sec\"\n    ticket: SEC-1\n    reason: r\n    issued_on: \"2026-12-25\"\n    expires_on: \"2026-12-20\"\n",
			wantErr: ErrInvalidWaiver,
		},
		{
			name:    "exceeds 90-day max lifetime (2099-01-01)",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    owner: \"@sec\"\n    ticket: SEC-1\n    reason: r\n    expires_on: \"2099-01-01\"\n",
			wantErr: ErrWaiverLifetimeExceeded,
		},
		{
			name:    "issued_on to expires_on exceeds 90-day max lifetime",
			yaml:    "version: 1\nwaivers:\n  - primary_key: \"" + pk + "\"\n    owner: \"@sec\"\n    ticket: SEC-1\n    reason: r\n    issued_on: \"2026-01-01\"\n    expires_on: \"2026-05-01\"\n",
			wantErr: ErrWaiverLifetimeExceeded,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseWaivers([]byte(tc.yaml), now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseWaivers() err = %v, want %v", err, tc.wantErr)
			}
			if WaiverExitCodeForError(err) != model.ExitIntegrityFail {
				t.Fatalf("WaiverExitCodeForError(err) = %v, want ExitIntegrityFail (2)", WaiverExitCodeForError(err))
			}
		})
	}
}

func TestApplyWaiversBoundariesCapacityAndPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 15, 18, 30, 0, 0, time.UTC)

	makeRec := func(rule, snippet string, class model.Classification, line int) model.MatchRecord {
		pk, _ := model.NewPrimaryKey("zizmor", rule, ".github/workflows/ci.yml", "jobs.build")
		return model.MatchRecord{
			Finding: model.Finding{
				Tool: "zizmor", RuleID: rule, File: ".github/workflows/ci.yml", Anchor: "jobs.build",
				PrimaryKey: pk, DetailHash: model.ComputeDetailHash(snippet),
				Severity: model.SeverityHigh, Message: rule, Span: model.SourceSpan{StartLine: line},
			},
			Classification: class,
			Blocking:       class == model.ClassNew,
		}
	}

	t.Run("exact date boundaries and expired C∩W_expired promotion", func(t *testing.T) {
		rToday := makeRec("r-today", "s1", model.ClassNew, 1)
		rDay14 := makeRec("r-day14", "s2", model.ClassNew, 2)
		rDay15 := makeRec("r-day15", "s3", model.ClassNew, 3)
		rExpired := makeRec("r-expired", "s4", model.ClassLegacy, 4) // previously baselined!

		wf := WaiversFile{
			Version: 1,
			Waivers: []Waiver{
				{PrimaryKey: rToday.Finding.PrimaryKey, Count: 1, Owner: "@sec", Ticket: "SEC-0", Reason: "today", ExpiresOn: "2026-12-15"},
				{PrimaryKey: rDay14.Finding.PrimaryKey, Count: 1, Owner: "@sec", Ticket: "SEC-14", Reason: "day14", ExpiresOn: "2026-12-29"},
				{PrimaryKey: rDay15.Finding.PrimaryKey, Count: 1, Owner: "@sec", Ticket: "SEC-15", Reason: "day15", ExpiresOn: "2026-12-30"},
				{PrimaryKey: rExpired.Finding.PrimaryKey, Count: 1, Owner: "@sec", Ticket: "SEC-OLD", Reason: "expired", ExpiresOn: "2026-12-14"},
			},
		}

		eval, err := ApplyWaivers([]model.MatchRecord{rToday, rDay14, rDay15, rExpired}, wf, now)
		if err != nil {
			t.Fatalf("ApplyWaivers() error: %v", err)
		}
		if eval.ActiveCount != 3 || eval.WaivedFindings != 3 || eval.ExpiredHits != 1 {
			t.Fatalf("unexpected counts: active=%d waived=%d expiredHits=%d", eval.ActiveCount, eval.WaivedFindings, eval.ExpiredHits)
		}
		if len(eval.ExpiringSoon) != 2 || len(eval.Expired) != 1 {
			t.Fatalf("unexpected expiring/expired slices: expiringSoon=%d expired=%d", len(eval.ExpiringSoon), len(eval.Expired))
		}

		byRule := make(map[string]model.MatchRecord)
		for _, rec := range eval.Records {
			byRule[rec.Finding.RuleID] = rec
		}
		if byRule["r-today"].Classification != model.ClassWaived || byRule["r-today"].WaiverTicket != "SEC-0" {
			t.Fatalf("expected r-today waived, got %+v", byRule["r-today"])
		}
		if byRule["r-expired"].Classification != model.ClassNew {
			t.Fatalf("expected r-expired promoted to ClassNew (C ∩ W_expired), got %+v", byRule["r-expired"])
		}

		// Verify DaysRemaining and ExpiringSoon flags
		for _, st := range eval.Statuses {
			switch st.Waiver.Ticket {
			case "SEC-0":
				if st.DaysRemaining != 0 || !st.ExpiringSoon || !st.Active {
					t.Fatalf("SEC-0 status mismatch: %+v", st)
				}
			case "SEC-14":
				if st.DaysRemaining != 14 || !st.ExpiringSoon || !st.Active {
					t.Fatalf("SEC-14 status mismatch: %+v", st)
				}
			case "SEC-15":
				if st.DaysRemaining != 15 || st.ExpiringSoon || !st.Active {
					t.Fatalf("SEC-15 status mismatch: %+v", st)
				}
			case "SEC-OLD":
				if st.DaysRemaining != -1 || !st.Expired || st.Active {
					t.Fatalf("SEC-OLD status mismatch: %+v", st)
				}
			}
		}
	})

	t.Run("multiplicity capacity capping: count 1 waives 1 of 2 identical findings", func(t *testing.T) {
		f1 := makeRec("r-cap", "same", model.ClassNew, 10)
		f2 := makeRec("r-cap", "same", model.ClassNew, 20)

		wf := WaiversFile{
			Version: 1,
			Waivers: []Waiver{
				{PrimaryKey: f1.Finding.PrimaryKey, Count: 1, Owner: "@sec", Ticket: "SEC-CAP", Reason: "cap 1", ExpiresOn: "2026-12-25"},
			},
		}

		eval, err := ApplyWaivers([]model.MatchRecord{f1, f2}, wf, now)
		if err != nil {
			t.Fatal(err)
		}
		if eval.WaivedFindings != 1 {
			t.Fatalf("WaivedFindings = %d, want 1", eval.WaivedFindings)
		}
		if eval.Records[0].Classification != model.ClassWaived || eval.Records[1].Classification != model.ClassNew {
			t.Fatalf("expected 1st waived and 2nd new, got %+v and %+v", eval.Records[0], eval.Records[1])
		}
	})

	t.Run("DetailHash-specific waiver takes precedence over wildcard waiver", func(t *testing.T) {
		fExact := makeRec("r-prec", "exact-snippet", model.ClassNew, 5)
		fOther := makeRec("r-prec", "other-snippet", model.ClassNew, 10)

		wf := WaiversFile{
			Version: 1,
			Waivers: []Waiver{
				{PrimaryKey: fExact.Finding.PrimaryKey, DetailHash: "", Count: 1, Owner: "@sec", Ticket: "SEC-WILDCARD", Reason: "wildcard", ExpiresOn: "2026-12-25"},
				{PrimaryKey: fExact.Finding.PrimaryKey, DetailHash: fExact.Finding.DetailHash, Count: 1, Owner: "@sec", Ticket: "SEC-EXACT", Reason: "exact", ExpiresOn: "2026-12-25"},
			},
		}

		eval, err := ApplyWaivers([]model.MatchRecord{fOther, fExact}, wf, now)
		if err != nil {
			t.Fatal(err)
		}
		if eval.WaivedFindings != 2 {
			t.Fatalf("WaivedFindings = %d, want 2", eval.WaivedFindings)
		}
		for _, rec := range eval.Records {
			if rec.Finding.DetailHash == fExact.Finding.DetailHash && rec.WaiverTicket != "SEC-EXACT" {
				t.Fatalf("expected SEC-EXACT for exact DetailHash, got %q", rec.WaiverTicket)
			}
			if rec.Finding.DetailHash == fOther.Finding.DetailHash && rec.WaiverTicket != "SEC-WILDCARD" {
				t.Fatalf("expected SEC-WILDCARD for other DetailHash, got %q", rec.WaiverTicket)
			}
		}
		if strings.Contains(eval.Statuses[0].Waiver.Ticket, "") && len(eval.Statuses) != 2 {
			t.Fatal("unexpected status count")
		}
	})
}
