package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/match"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

type tightenSummary struct {
	BeforeEntries   int    `json:"before_entries"`
	AfterEntries    int    `json:"after_entries"`
	BeforeTotal     int    `json:"before_total"`
	AfterTotal      int    `json:"after_total"`
	RemovedTotal    int    `json:"removed_total"`
	ModifiedEntries int    `json:"modified_entries"`
	IntegrityHash   string `json:"integrity_hash"`
	DryRun          bool   `json:"dry_run"`
}

// runTighten executes `ratchet tighten [flags]`.
func runTighten(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("tighten", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		baselineFlag string
		inputsFlag   stringSliceFlag
		policyFlag   string
		toolsFlag    string
		targetFlag   string
		dryRunFlag   bool
		jsonFlag     bool
	)

	fs.StringVar(&baselineFlag, "baseline", ".github/ratchet/baseline.json", "baseline file path")
	fs.Var(&inputsFlag, "input", "scanner input (<tool>=<path> or <tool>:<format>=<path>)")
	fs.StringVar(&policyFlag, "policy", policy.DefaultPolicyPath, "policy file path")
	fs.StringVar(&toolsFlag, "tools", "", "comma-separated list of scanned tools eligible for tightening")
	fs.StringVar(&targetFlag, "target", "", "optional target branch for Git rename detection")
	fs.BoolVar(&dryRunFlag, "dry-run", false, "compute tightened baseline without writing to disk")
	fs.BoolVar(&jsonFlag, "json", false, "output JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printTightenUsage(stdout)
			return model.ExitPass
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for tighten\n", fs.Arg(0))
		return model.ExitConfigError
	}
	if targetFlag != "" {
		if err := gitctx.ValidateGitRef(targetFlag); err != nil {
			fmt.Fprintf(stderr, "error: invalid --target %q: %v\n", targetFlag, err)
			return model.ExitConfigError
		}
	}

	inputs, err := parseToolInputs(inputsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}

	repoRoot, err := resolveWorkspaceRoot()
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to resolve workspace root: %v\n", err)
		return model.ExitConfigError
	}

	cleanBaseline, baselinePath, err := resolveSafePathInRoot(repoRoot, baselineFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --baseline path %q: %v\n", baselineFlag, err)
		return model.ExitConfigError
	}

	if _, err := os.Lstat(baselinePath); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stderr, "error: baseline file %q does not exist\n", cleanBaseline)
			return model.ExitConfigError
		}
		fmt.Fprintf(stderr, "error: failed to inspect baseline %q: %v\n", cleanBaseline, err)
		return model.ExitConfigError
	}

	pol, _, _, code := loadOptionalPolicy(repoRoot, policyFlag, stderr)
	if code != model.ExitPass {
		return code
	}

	limits, err := pol.ResolvedLimits()
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid policy limits: %v\n", err)
		return model.ExitConfigError
	}

	existing, err := baseline.ReadBaselineFile(baselinePath, limits.MaxSARIFBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to verify baseline %q: %v\n", cleanBaseline, err)
		return baseline.ExitCodeForError(err)
	}

	scannedTools := make(map[string]bool)
	for _, inp := range inputs {
		scannedTools[inp.ToolOverride] = true
	}
	if strings.TrimSpace(toolsFlag) != "" {
		for _, part := range strings.Split(toolsFlag, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t != "" {
				scannedTools[t] = true
			}
		}
	}

	findings, parsedVersions, code := ingestToolInputs(repoRoot, pol, inputs, stderr)
	if code != model.ExitPass {
		return code
	}

	scannerVersions := make(map[string]string, len(existing.ScannerVersions)+len(parsedVersions))
	for k, v := range existing.ScannerVersions {
		scannerVersions[k] = v
	}
	for k, v := range parsedVersions {
		scannerVersions[k] = v
	}

	var renameMap gitctx.RenameMap
	if targetFlag != "" {
		repo, err := gitctx.OpenRepo(repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "error: --target rename detection requires a Git repository: %v\n", err)
			return gitctx.ExitCodeForError(err)
		}
		renameMap, err = repo.DetectRenames(context.Background(), targetFlag, "HEAD", gitctx.DefaultRenameSimilarityThreshold)
		if err != nil {
			fmt.Fprintf(stderr, "error: rename detection against %q failed: %v\n", targetFlag, err)
			return gitctx.ExitCodeForError(err)
		}
	}

	findingsByTool := make(map[string][]model.Finding)
	for _, f := range findings {
		findingsByTool[f.Tool] = append(findingsByTool[f.Tool], f)
	}

	entriesByTool := make(map[string][]model.BaselineEntry)
	for _, e := range existing.Entries {
		entriesByTool[e.Tool] = append(entriesByTool[e.Tool], e)
	}

	toolNames := make([]string, 0, len(entriesByTool))
	for t := range entriesByTool {
		toolNames = append(toolNames, t)
	}
	slices.Sort(toolNames)

	tightenedEntries := make([]model.BaselineEntry, 0, len(existing.Entries))
	allowedModified := make(map[model.PrimaryKey]map[model.DetailHash]bool)
	modifiedFindingCount := 0

	for _, tool := range toolNames {
		toolEntries := entriesByTool[tool]
		if !scannedTools[tool] {
			tightenedEntries = append(tightenedEntries, toolEntries...)
			continue
		}

		var remapped []gitctx.RemappedBaselineEntry
		if len(renameMap.OldToNew) > 0 {
			remapped, err = renameMap.RemapBaselineEntries(toolEntries)
			if err != nil {
				fmt.Fprintf(stderr, "error: failed to remap renamed entries for tool %q: %v\n", tool, err)
				return model.ExitInternalError
			}
		} else {
			remapped = match.RemappedFromEntries(toolEntries)
		}

		res, err := match.MatchAll(findingsByTool[tool], remapped)
		if err != nil {
			fmt.Fprintf(stderr, "error: matching failed for tool %q: %v\n", tool, err)
			return model.ExitInternalError
		}

		kept, modCount := buildTightenedEntriesFromRecords(res.Records)
		tightenedEntries = append(tightenedEntries, kept...)
		modifiedFindingCount += modCount

		for pk, hashes := range baseline.AllowedModifiedHashesFromRecords(res.Records) {
			if allowedModified[pk] == nil {
				allowedModified[pk] = make(map[model.DetailHash]bool)
			}
			for dh := range hashes {
				allowedModified[pk][dh] = true
			}
		}
	}

	tightened, err := baseline.BuildBaseline("", scannerVersions, tightenedEntries)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to build tightened baseline: %v\n", err)
		return model.ExitInternalError
	}

	if len(renameMap.OldToNew) == 0 {
		if _, err := baseline.VerifyMonotonicSubset(tightened, existing, allowedModified); err != nil {
			fmt.Fprintf(stderr, "error: tightened baseline failed monotonic subset invariant: %v\n", err)
			return model.ExitIntegrityFail
		}
	}

	if !dryRunFlag {
		raw, err := baseline.MarshalBaseline(tightened)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to encode tightened baseline: %v\n", err)
			return model.ExitInternalError
		}
		if err := emit.WriteArtifactFile(baselinePath, raw); err != nil {
			fmt.Fprintf(stderr, "error: failed to write tightened baseline %q: %v\n", cleanBaseline, err)
			return model.ExitInternalError
		}
	}

	beforeTotal := totalEntryFindings(existing.Entries)
	afterTotal := totalEntryFindings(tightened.Entries)
	summary := tightenSummary{
		BeforeEntries:   existing.EntryCount,
		AfterEntries:    tightened.EntryCount,
		BeforeTotal:     beforeTotal,
		AfterTotal:      afterTotal,
		RemovedTotal:    beforeTotal - afterTotal,
		ModifiedEntries: modifiedFindingCount,
		IntegrityHash:   tightened.IntegrityHash,
		DryRun:          dryRunFlag,
	}

	if jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			fmt.Fprintf(stderr, "error: failed to encode JSON summary: %v\n", err)
			return model.ExitInternalError
		}
		return model.ExitPass
	}

	fmt.Fprintf(
		stdout,
		"baseline tightened: entries=%d->%d total_findings=%d->%d removed=%d modified=%d dry_run=%t integrity_hash=%s\n",
		summary.BeforeEntries,
		summary.AfterEntries,
		summary.BeforeTotal,
		summary.AfterTotal,
		summary.RemovedTotal,
		summary.ModifiedEntries,
		summary.DryRun,
		summary.IntegrityHash,
	)
	return model.ExitPass
}

func printTightenUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet tighten [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --baseline <path>       Baseline file path (default \".github/ratchet/baseline.json\")")
	fmt.Fprintln(w, "  --input <tool=path>     Fresh scanner report from HEAD (repeatable)")
	fmt.Fprintln(w, "  --policy <path>         Policy file path (default \".ratchet.yml\")")
	fmt.Fprintln(w, "  --tools <csv>           Comma-separated list of scanned tools")
	fmt.Fprintln(w, "  --target <branch>       Optional target branch for rename detection")
	fmt.Fprintln(w, "  --dry-run               Compute tightened baseline without writing")
	fmt.Fprintln(w, "  --json                  Emit structured JSON summary")
}

type tightenedGroupKey struct {
	pk model.PrimaryKey
	dh model.DetailHash
}

func buildTightenedEntriesFromRecords(records []model.MatchRecord) ([]model.BaselineEntry, int) {
	grouped := make(map[tightenedGroupKey]*model.BaselineEntry)
	modifiedCount := 0

	for _, rec := range records {
		if rec.Classification != model.ClassLegacy && rec.Classification != model.ClassLegacyModified {
			continue
		}
		if rec.BaselineEntry == nil {
			continue
		}
		if rec.Classification == model.ClassLegacyModified {
			modifiedCount++
		}

		k := tightenedGroupKey{
			pk: rec.Finding.PrimaryKey,
			dh: rec.Finding.DetailHash,
		}
		if existing, ok := grouped[k]; ok {
			existing.Count++
			if rec.BaselineEntry.FirstSeen < existing.FirstSeen {
				existing.FirstSeen = rec.BaselineEntry.FirstSeen
			}
			if rec.BaselineEntry.Severity.Rank() > existing.Severity.Rank() {
				existing.Severity = rec.BaselineEntry.Severity
			}
			existing.WeakAnchor = existing.WeakAnchor || rec.BaselineEntry.WeakAnchor
			continue
		}

		grouped[k] = &model.BaselineEntry{
			PrimaryKey: rec.Finding.PrimaryKey,
			Tool:       rec.Finding.Tool,
			RuleID:     rec.Finding.RuleID,
			File:       rec.Finding.File,
			Anchor:     rec.Finding.Anchor,
			DetailHash: rec.Finding.DetailHash,
			Count:      1,
			Severity:   rec.BaselineEntry.Severity,
			FirstSeen:  rec.BaselineEntry.FirstSeen,
			WeakAnchor: rec.BaselineEntry.WeakAnchor,
		}
	}

	out := make([]model.BaselineEntry, 0, len(grouped))
	for _, e := range grouped {
		out = append(out, *e)
	}
	slices.SortFunc(out, model.CompareBaselineEntries)
	return out, modifiedCount
}
