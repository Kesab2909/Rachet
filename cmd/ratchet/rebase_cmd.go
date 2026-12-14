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
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

type rebaseSummary struct {
	Status        string `json:"status"`
	OutMap        string `json:"out_map"`
	OutBaseline   string `json:"out_baseline,omitempty"`
	MappingCount  int    `json:"mapping_count"`
	IntegrityHash string `json:"integrity_hash"`
}

// runRebase executes `ratchet rebase [flags]`.
func runRebase(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("rebase", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		baselineFlag    string
		mapsFlag        multiFlag
		outMapFlag      string
		outBaselineFlag string
		reasonFlag      string
		jsonFlag        bool
	)

	fs.StringVar(&baselineFlag, "baseline", gitctx.DefaultBaselinePath, "baseline file path")
	fs.Var(&mapsFlag, "map", "primary key mapping (<old_primary_key>=<new_primary_key>, repeatable)")
	fs.StringVar(&outMapFlag, "out-map", baseline.DefaultMigrationMapPath, "output migration map path")
	fs.StringVar(&outBaselineFlag, "out-baseline", "", "optional output path for migrated baseline.json")
	fs.StringVar(&reasonFlag, "reason", "", "optional audit reason recorded in migration mappings")
	fs.BoolVar(&jsonFlag, "json", false, "output JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRebaseUsage(stdout)
			return model.ExitPass
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for rebase\n", fs.Arg(0))
		return model.ExitConfigError
	}
	if len(mapsFlag) == 0 {
		fmt.Fprintln(stderr, "error: at least one --map <old_primary_key>=<new_primary_key> is required")
		return model.ExitConfigError
	}

	renames, err := parseRebaseMaps(mapsFlag)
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

	bf, err := baseline.ReadBaselineFile(baselinePath, ingest.HardMaxSARIFBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to verify baseline %q: %v\n", cleanBaseline, err)
		return baseline.ExitCodeForError(err)
	}

	mm, err := baseline.GenerateRebaseMap(buildinfo.Current().Version, bf, renames, strings.TrimSpace(reasonFlag))
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to generate rebase migration map: %v\n", err)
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

	summary := rebaseSummary{
		Status:        "rebased",
		OutMap:        cleanOutMap,
		OutBaseline:   cleanOutBaseline,
		MappingCount:  mm.MappingCount,
		IntegrityHash: mm.IntegrityHash,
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
		"rebase map written: path=%s mappings=%d integrity_hash=%s\n",
		summary.OutMap,
		summary.MappingCount,
		summary.IntegrityHash,
	)
	return model.ExitPass
}

func parseRebaseMaps(rawMaps []string) (map[model.PrimaryKey]model.PrimaryKey, error) {
	out := make(map[model.PrimaryKey]model.PrimaryKey, len(rawMaps))
	for _, raw := range rawMaps {
		oldStr, newStr, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("malformed --map %q: expected <old_primary_key>=<new_primary_key>", raw)
		}
		oldPK := model.PrimaryKey(strings.TrimSpace(oldStr))
		newPK := model.PrimaryKey(strings.TrimSpace(newStr))
		if _, _, _, _, err := oldPK.Parse(); err != nil {
			return nil, fmt.Errorf("invalid old primary_key in --map %q: %w", raw, err)
		}
		if _, _, _, _, err := newPK.Parse(); err != nil {
			return nil, fmt.Errorf("invalid new primary_key in --map %q: %w", raw, err)
		}
		if _, exists := out[oldPK]; exists {
			return nil, fmt.Errorf("duplicate old primary_key %q in --map", oldPK)
		}
		out[oldPK] = newPK
	}
	return out, nil
}

func printRebaseUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet rebase [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --baseline <path>       Baseline file path (default \".github/ratchet/baseline.json\")")
	fmt.Fprintln(w, "  --map <old=new>         PrimaryKey mapping (repeatable, required)")
	fmt.Fprintln(w, "  --out-map <path>        Output migration map path (default \".github/ratchet/migration-map.json\")")
	fmt.Fprintln(w, "  --out-baseline <path>   Optional output path for migrated baseline.json")
	fmt.Fprintln(w, "  --reason <text>         Optional audit reason")
	fmt.Fprintln(w, "  --json                  Emit structured JSON summary")
}
