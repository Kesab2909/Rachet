package engine

import (
	"testing"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

func makeEngineFinding(t *testing.T, tool, ruleID, file, anchor, snippet string, sev model.Severity, line int) model.Finding {
	t.Helper()
	pk, err := model.NewPrimaryKey(tool, ruleID, file, anchor)
	if err != nil {
		t.Fatal(err)
	}
	return model.Finding{
		Tool:       tool,
		RuleID:     ruleID,
		File:       file,
		Anchor:     anchor,
		PrimaryKey: pk,
		DetailHash: model.ComputeDetailHash(snippet),
		Severity:   sev,
		Message:    "finding-" + ruleID,
		Span:       model.SourceSpan{StartLine: line},
	}
}

func makeEngineBaselineEntry(t *testing.T, tool, ruleID, file, anchor, snippet string, sev model.Severity, count int) model.BaselineEntry {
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
		Severity:   sev,
		FirstSeen:  "2026-01-01T00:00:00Z",
	}
}

func TestDecisionHashInvarianceAndSensitivity(t *testing.T) {
	pol := policy.DefaultPolicy()
	pol.DefaultMode = model.ModeEnforce
	pol.Tools["zizmor"] = policy.ToolPolicy{Mode: model.ModeEnforce}

	f1 := makeEngineFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build", "uses: actions/checkout@v4", model.SeverityHigh, 10)

	baseIn := EvaluationInput{
		NowUTC: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
		GitContext: gitctx.Context{
			TargetTreeSHA: "1111111111111111111111111111111111111111",
			HeadTreeSHA:   "2222222222222222222222222222222222222222",
		},
		Bootstrap:   gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
		Policy:      pol,
		ToolRuns:    []ToolRunInput{{Tool: "zizmor", Status: model.ScannerOK, Version: "1.11.0", Findings: []model.Finding{f1}}},
		RunURL:      "https://ci.example/runs/1",
		DurationsMS: map[string]int64{"zizmor": 120},
	}

	r1, err := Evaluate(baseIn)
	if err != nil {
		t.Fatalf("Evaluate(1) unexpected error: %v", err)
	}

	// Different timestamp (same day), RunURL, DurationsMS -> identical DecisionHash
	in2 := baseIn
	in2.NowUTC = time.Date(2026, 12, 15, 22, 45, 0, 0, time.UTC)
	in2.RunURL = "https://ci.example/runs/999"
	in2.DurationsMS = map[string]int64{"zizmor": 9876}

	r2, err := Evaluate(in2)
	if err != nil {
		t.Fatalf("Evaluate(2) unexpected error: %v", err)
	}
	if r1.DecisionHash != r2.DecisionHash {
		t.Fatalf("DecisionHash changed on ephemeral metadata: %s vs %s", r1.DecisionHash, r2.DecisionHash)
	}
	if _, err := model.ParseDetailHash(r1.DecisionHash); err != nil {
		t.Fatalf("invalid DecisionHash %q: %v", r1.DecisionHash, err)
	}

	// Changing TargetTreeSHA changes DecisionHash
	in3 := baseIn
	in3.GitContext.TargetTreeSHA = "3333333333333333333333333333333333333333"
	r3, err := Evaluate(in3)
	if err != nil {
		t.Fatal(err)
	}
	if r3.DecisionHash == r1.DecisionHash {
		t.Fatal("DecisionHash did not change when TargetTreeSHA changed")
	}

	// Changing Policy FailOn changes DecisionHash
	in4 := baseIn
	in4.Policy.FailOn = model.SeverityCritical
	r4, err := Evaluate(in4)
	if err != nil {
		t.Fatal(err)
	}
	if r4.DecisionHash == r1.DecisionHash {
		t.Fatal("DecisionHash did not change when Policy/Verdict changed")
	}
}

func TestModeAwareFailClosedScannerIntegrity(t *testing.T) {
	t.Run("enforce-mode tool failure exits 3", func(t *testing.T) {
		pol := policy.DefaultPolicy()
		pol.Tools["zizmor"] = policy.ToolPolicy{Mode: model.ModeEnforce}

		rec, err := Evaluate(EvaluationInput{
			NowUTC:    time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
			Bootstrap: gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
			Policy:    pol,
			ToolRuns:  []ToolRunInput{{Tool: "zizmor", Status: model.ScannerFailed, ErrorDetail: "exit code 1"}},
		})
		if err == nil || rec.ExitCode != model.ExitScannerError {
			t.Fatalf("expected ExitScannerError (3) + error, got code=%v err=%v", rec.ExitCode, err)
		}
	})

	t.Run("warn/shadow tool failure degrades without resolving baseline debt", func(t *testing.T) {
		pol := policy.DefaultPolicy()
		pol.Scope = model.ScopeFull
		pol.Tools["trivy"] = policy.ToolPolicy{Mode: model.ModeWarn}

		trivyEntry := makeEngineBaselineEntry(t, "trivy", "CVE-2026-1", "Dockerfile", "pkg:openssl", "openssl", model.SeverityHigh, 2)
		bf, err := baseline.BuildBaseline("1.0.0", nil, []model.BaselineEntry{trivyEntry})
		if err != nil {
			t.Fatal(err)
		}

		rec, err := Evaluate(EvaluationInput{
			NowUTC:         time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
			Bootstrap:      gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
			Policy:         pol,
			TargetBaseline: &bf,
			HeadFiles:      map[string]bool{"Dockerfile": true},
			ToolRuns:       []ToolRunInput{{Tool: "trivy", Status: model.ScannerFailed, ErrorDetail: "timeout"}},
		})
		if err != nil || rec.ExitCode != model.ExitPass {
			t.Fatalf("expected ExitPass (0), got code=%v err=%v", rec.ExitCode, err)
		}
		if rec.ToolStatuses["trivy"] != model.ScannerDegraded {
			t.Fatalf("ToolStatuses[trivy] = %q, want degraded", rec.ToolStatuses["trivy"])
		}
		if rec.FixedCount != 0 || len(rec.ResolvedDebt) != 0 {
			t.Fatalf("degraded tool must never resolve baseline debt: fixed=%d resolved=%+v", rec.FixedCount, rec.ResolvedDebt)
		}
	})
}

func TestScopeGuardAndAuditableBurnDownPartitioning(t *testing.T) {
	pol := policy.DefaultPolicy()
	pol.Exclude = []string{"vendor/**"}
	pol.Tools["checkov"] = policy.ToolPolicy{Mode: model.ModeEnforce}

	eFixed := makeEngineBaselineEntry(t, "checkov", "CKV_1", "infra/main.tf", "aws_s3_bucket.fixed", "s1", model.SeverityHigh, 1)
	eRemoved := makeEngineBaselineEntry(t, "checkov", "CKV_2", "infra/deleted.tf", "aws_s3_bucket.del", "s2", model.SeverityHigh, 1)
	eExcluded := makeEngineBaselineEntry(t, "checkov", "CKV_3", "vendor/mod.tf", "aws_s3_bucket.vend", "s3", model.SeverityHigh, 1)

	bf, err := baseline.BuildBaseline("1.0.0", nil, []model.BaselineEntry{eFixed, eRemoved, eExcluded})
	if err != nil {
		t.Fatal(err)
	}

	// ScopeChanged: ResolvedDebt must stay empty; InformationalResolvedCount == 3
	recChanged, err := Evaluate(EvaluationInput{
		NowUTC:         time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
		Scope:          model.ScopeChanged,
		Bootstrap:      gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
		Policy:         pol,
		TargetBaseline: &bf,
		HeadFiles:      map[string]bool{"infra/main.tf": true, "vendor/mod.tf": true},
		ToolRuns:       []ToolRunInput{{Tool: "checkov", Status: model.ScannerOK, Version: "3.2.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(recChanged.ResolvedDebt) != 0 || recChanged.FixedCount != 0 || recChanged.InformationalResolvedCount != 3 {
		t.Fatalf("ScopeChanged leaked authoritative resolved debt: %+v", recChanged)
	}

	// ScopeFull: partitions 1 fixed, 1 removed, 1 excluded
	recFull, err := Evaluate(EvaluationInput{
		NowUTC:         time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
		Scope:          model.ScopeFull,
		Bootstrap:      gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
		Policy:         pol,
		TargetBaseline: &bf,
		HeadFiles:      map[string]bool{"infra/main.tf": true, "vendor/mod.tf": true},
		ToolRuns:       []ToolRunInput{{Tool: "checkov", Status: model.ScannerOK, Version: "3.2.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if recFull.FixedCount != 1 || recFull.RemovedCount != 1 || recFull.ExcludedCount != 1 || len(recFull.ResolvedDebt) != 3 {
		t.Fatalf("unexpected ScopeFull burn-down partition: fixed=%d removed=%d excluded=%d len=%d",
			recFull.FixedCount, recFull.RemovedCount, recFull.ExcludedCount, len(recFull.ResolvedDebt))
	}
}

func TestMonotonicSubsetMigrationBootstrapWaiversAndSuppressions(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	pol := policy.DefaultPolicy()
	pol.DefaultMode = model.ModeEnforce
	pol.Tools["zizmor"] = policy.ToolPolicy{Mode: model.ModeEnforce}

	t.Run("BootstrapStateDeleted fails closed ExitIntegrityFail", func(t *testing.T) {
		rec, err := Evaluate(EvaluationInput{
			NowUTC:    now,
			Bootstrap: gitctx.BootstrapStatus{State: gitctx.BaselineStateDeleted, Reason: "deleted"},
			Policy:    pol,
		})
		if err == nil || rec.ExitCode != model.ExitIntegrityFail {
			t.Fatalf("expected ExitIntegrityFail (2), got %v (%v)", rec.ExitCode, err)
		}
	})

	t.Run("BootstrapStateBootstrap forces shadow mode ExitPass", func(t *testing.T) {
		f := makeEngineFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build", "uses: actions/checkout@v3", model.SeverityCritical, 5)
		rec, err := Evaluate(EvaluationInput{
			NowUTC:    now,
			Bootstrap: gitctx.BootstrapStatus{State: gitctx.BaselineStateBootstrap},
			Policy:    pol,
			ToolRuns:  []ToolRunInput{{Tool: "zizmor", Status: model.ScannerOK, Findings: []model.Finding{f}}},
		})
		if err != nil || rec.ExitCode != model.ExitPass || !rec.BootstrapMode || rec.BlockingCount != 0 {
			t.Fatalf("expected BootstrapMode shadow pass, got code=%v bootstrap=%v blocking=%d err=%v", rec.ExitCode, rec.BootstrapMode, rec.BlockingCount, err)
		}
	})

	t.Run("Subset tampering vs migration map and legacy-modified edit", func(t *testing.T) {
		oldE := makeEngineBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.old", "uses: actions/checkout@v3", model.SeverityMedium, 1)
		newE := makeEngineBaselineEntry(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.new", "uses: actions/checkout@v3", model.SeverityMedium, 1)
		extraE := makeEngineBaselineEntry(t, "zizmor", "artipacked", ".github/workflows/ci.yml", "jobs.other", "persist", model.SeverityMedium, 1)

		mergeBaseBF, _ := baseline.BuildBaseline("1.0.0", nil, []model.BaselineEntry{oldE})
		prTamperedBF, _ := baseline.BuildBaseline("1.0.0", nil, []model.BaselineEntry{oldE, extraE})
		prRemappedBF, _ := baseline.BuildBaseline("1.0.0", nil, []model.BaselineEntry{newE})

		fOld := makeEngineFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.old", "uses: actions/checkout@v3", model.SeverityMedium, 5)

		// Tampered PR adding extra entry fails closed
		recTamper, err := Evaluate(EvaluationInput{
			NowUTC:            now,
			Bootstrap:         gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
			Policy:            pol,
			TargetBaseline:    &mergeBaseBF,
			MergeBaseBaseline: &mergeBaseBF,
			PRBaseline:        &prTamperedBF,
			ToolRuns:          []ToolRunInput{{Tool: "zizmor", Status: model.ScannerOK, Findings: []model.Finding{fOld}}},
		})
		if err == nil || recTamper.ExitCode != model.ExitIntegrityFail {
			t.Fatalf("expected ExitIntegrityFail for subset tamper, got %v (%v)", recTamper.ExitCode, err)
		}

		// Remapped PR with TargetMigrationMap passes cleanly
		mm, err := baseline.GenerateRebaseMap("1.0.0", mergeBaseBF, map[model.PrimaryKey]model.PrimaryKey{
			oldE.PrimaryKey: newE.PrimaryKey,
		}, "step renamed")
		if err != nil {
			t.Fatal(err)
		}
		recMigrated, err := Evaluate(EvaluationInput{
			NowUTC:             now,
			Bootstrap:          gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
			Policy:             pol,
			TargetBaseline:     &mergeBaseBF,
			MergeBaseBaseline:  &mergeBaseBF,
			PRBaseline:         &prRemappedBF,
			TargetMigrationMap: &mm,
			ToolRuns:           []ToolRunInput{{Tool: "zizmor", Status: model.ScannerOK, Findings: []model.Finding{fOld}}},
		})
		if err != nil || recMigrated.ExitCode != model.ExitPass {
			t.Fatalf("expected ExitPass with TargetMigrationMap, got %v (%v)", recMigrated.ExitCode, err)
		}
	})

	t.Run("Expired waiver and blocking inline suppression exit 1", func(t *testing.T) {
		f := makeEngineFinding(t, "zizmor", "unpinned-uses", ".github/workflows/ci.yml", "jobs.build", "uses: actions/checkout@v3", model.SeverityHigh, 5)
		expWaivers := policy.WaiversFile{
			Version: 1,
			Waivers: []policy.Waiver{
				{PrimaryKey: f.PrimaryKey, Count: 1, Owner: "@sec", Ticket: "SEC-1", Reason: "expired", ExpiresOn: "2026-12-14"},
			},
		}
		recExp, err := Evaluate(EvaluationInput{
			NowUTC:        now,
			Bootstrap:     gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
			Policy:        pol,
			TargetWaivers: &expWaivers,
			ToolRuns:      []ToolRunInput{{Tool: "zizmor", Status: model.ScannerOK, Findings: []model.Finding{f}}},
		})
		if err != nil || recExp.ExitCode != model.ExitRegressions || recExp.ExpiredWaiverHits != 1 {
			t.Fatalf("expected ExitRegressions (1) on expired waiver, got code=%v hits=%d err=%v", recExp.ExitCode, recExp.ExpiredWaiverHits, err)
		}

		// Clean findings, but blocking inline suppression
		recSup, err := Evaluate(EvaluationInput{
			NowUTC:    now,
			Bootstrap: gitctx.BootstrapStatus{State: gitctx.BaselineStatePresent},
			Policy:    pol,
			ToolRuns:  []ToolRunInput{{Tool: "zizmor", Status: model.ScannerOK}},
			SuppressionAudit: &policy.SuppressionAuditResult{
				Mode:     model.ModeEnforce,
				MaxNew:   0,
				NewCount: 1,
				Blocking: true,
			},
		})
		if err != nil || recSup.ExitCode != model.ExitRegressions || recSup.Verdict != "block" {
			t.Fatalf("expected ExitRegressions (1) on blocking suppression, got code=%v verdict=%q err=%v", recSup.ExitCode, recSup.Verdict, err)
		}
	})
}
