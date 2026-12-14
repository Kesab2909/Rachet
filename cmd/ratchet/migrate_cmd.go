package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
)

type migrateSummary struct {
	Status             string                `json:"status"`
	OutMap             string                `json:"out_map"`
	OutBaseline        string                `json:"out_baseline,omitempty"`
	MappingCount       int                   `json:"mapping_count"`
	MappedCount        int                   `json:"mapped_count"`
	TotalBaselineCount int                   `json:"total_baseline_count"`
	UnmappedCount      int                   `json:"unmapped_count"`
	UnmappedEntries    []model.BaselineEntry `json:"unmapped_entries"`
	IntegrityHash      string                `json:"integrity_hash"`
}

// runMigrate executes `ratchet migrate [flags]`.
func runMigrate(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		baselineFlag    string
		toFlag          multiFlag
		outMapFlag      string
		outBaselineFlag string
		policyFlag      string
		jsonFlag        bool
	)

	fs.StringVar(&baselineFlag, "baseline", gitctx.DefaultBaselinePath, "baseline file path")
	fs.Var(&toFlag, "to", "upgraded scanner report (<tool>=<path>, <tool>:<format>=<path>, repeatable)")
	fs.StringVar(&outMapFlag, "out-map", baseline.DefaultMigrationMapPath, "output migration map path")
	fs.StringVar(&outBaselineFlag, "out-baseline", "", "optional output path for migrated baseline.json")
	fs.StringVar(&policyFlag, "policy", policy.DefaultPolicyPath, "policy file path")
	fs.BoolVar(&jsonFlag, "json", false, "output JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printMigrateUsage(stdout)
			return model.ExitPass
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for migrate\n", fs.Arg(0))
		return model.ExitConfigError
	}
	if len(toFlag) == 0 {
		fmt.Fprintln(stderr, "error: at least one --to <tool>=<path> is required")
		return model.ExitConfigError
	}

	inputs, err := parseToolInputs(toFlag)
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

	cleanOutMap, outMapPath, err := resolveSafePathInRoot(repoRoot, outMapFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --out-map path %q: %v\n", outMapFlag, err)
		return model.ExitConfigError
	}

	var cleanOutBaseline, outBaselinePath string
	if strings.TrimSpace(outBaselineFlag) != "" {
		cleanOutBaseline, outBaselinePath, err = resolveSafePathInRoot(repoRoot, outBaselineFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --out-baseline path %q: %v\n", outBaselineFlag, err)
			return model.ExitConfigError
		}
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

	bf, err := baseline.ReadBaselineFile(baselinePath, limits.MaxSARIFBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to verify baseline %q: %v\n", cleanBaseline, err)
		return baseline.ExitCodeForError(err)
	}

	newFindings, _, code := ingestToolInputs(repoRoot, pol, inputs, stderr)
	if code != model.ExitPass {
		return code
	}

	mm, report, err := baseline.GenerateMigrationMapFromSARIF(buildinfo.Current().Version, bf, newFindings)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to generate migration map: %v\n", err)
		return model.ExitIntegrityFail
	}

	rawMap, err := baseline.MarshalMigrationMap(mm)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to marshal migration map: %v\n", err)
		return model.ExitInternalError
	}
	if err := emit.WriteArtifactFile(outMapPath, rawMap); err != nil {
		fmt.Fprintf(stderr, "error: failed to write migration map %q: %v\n", cleanOutMap, err)
		return model.ExitInternalError
	}

	if outBaselinePath != "" {
		migratedBF, err := baseline.ApplyTargetMigrationMap(bf, mm)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to apply migration map to baseline: %v\n", err)
			return model.ExitIntegrityFail
		}
		rawBF, err := baseline.MarshalBaseline(migratedBF)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to marshal migrated baseline: %v\n", err)
			return model.ExitInternalError
		}
		if err := emit.WriteArtifactFile(outBaselinePath, rawBF); err != nil {
			fmt.Fprintf(stderr, "error: failed to write migrated baseline %q: %v\n", cleanOutBaseline, err)
			return model.ExitInternalError
		}
	}

	unmapped := report.UnmappedEntries
	if unmapped == nil {
		unmapped = []model.BaselineEntry{}
	}

	summary := migrateSummary{
		Status:             "migrated",
		OutMap:             cleanOutMap,
		OutBaseline:        cleanOutBaseline,
		MappingCount:       mm.MappingCount,
		MappedCount:        report.MappedCount,
		TotalBaselineCount: report.TotalBaselineCount,
		UnmappedCount:      len(unmapped),
		UnmappedEntries:    unmapped,
		IntegrityHash:      mm.IntegrityHash,
	}

	if jsonFlag {
		raw, err := encodeJSONPretty(summary)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to encode JSON summary: %v\n", err)
			return model.ExitInternalError
		}
		fmt.Fprint(stdout, string(raw))
		return model.ExitPass
	}

	fmt.Fprintf(
		stdout,
		"migration map written: path=%s mappings=%d mapped_findings=%d baseline_entries=%d unmapped_entries=%d integrity_hash=%s\n",
		summary.OutMap,
		summary.MappingCount,
		summary.MappedCount,
		summary.TotalBaselineCount,
		summary.UnmappedCount,
		summary.IntegrityHash,
	)
	for _, entry := range unmapped {
		fmt.Fprintf(stdout, "  unmapped: %s (count=%d)\n", entry.PrimaryKey, entry.Count)
	}
	return model.ExitPass
}

func printMigrateUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet migrate [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --baseline <path>       Baseline file path (default \".github/ratchet/baseline.json\")")
	fmt.Fprintln(w, "  --to <tool=path>        Upgraded scanner report (repeatable, required)")
	fmt.Fprintln(w, "  --out-map <path>        Output migration map path (default \".github/ratchet/migration-map.json\")")
	fmt.Fprintln(w, "  --out-baseline <path>   Optional output path for migrated baseline.json")
	fmt.Fprintln(w, "  --policy <path>         Policy file path (default \".ratchet.yml\")")
	fmt.Fprintln(w, "  --json                  Emit structured JSON summary")
}
