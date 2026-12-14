package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
	"github.com/Kesab2909/ratchet/internal/rules"
)

const starterPolicyYAML = `version: 2
default_mode: shadow
fail_on: high
scope: changed
`

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

type toolInputSpec struct {
	ToolOverride string
	Format       string
	Path         string
}

type baselineInitSummary struct {
	Status        string   `json:"status"`
	BaselinePath  string   `json:"baseline_path"`
	EntryCount    int      `json:"entry_count"`
	TotalFindings int      `json:"total_findings"`
	IntegrityHash string   `json:"integrity_hash"`
	Tools         []string `json:"tools"`
}

// runBaseline dispatches `ratchet baseline <subcommand> [flags]`.
func runBaseline(args []string, stdout, stderr io.Writer) model.ExitCode {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: missing baseline subcommand; usage: ratchet baseline init [flags]")
		return model.ExitConfigError
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "init":
		return runBaselineInit(rest, stdout, stderr)
	case "help", "--help", "-h":
		printBaselineUsage(stdout)
		return model.ExitPass
	default:
		fmt.Fprintf(stderr, "error: unknown baseline subcommand %q; usage: ratchet baseline init [flags]\n", sub)
		return model.ExitConfigError
	}
}

func printBaselineUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet baseline init [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --target <branch>       Target branch name (default \"main\")")
	fmt.Fprintln(w, "  --out <path>            Output baseline path (default \".github/ratchet/baseline.json\")")
	fmt.Fprintln(w, "  --policy <path>         Policy file path (default \".ratchet.yml\")")
	fmt.Fprintln(w, "  --input <tool=path>     Scanner report input (repeatable)")
	fmt.Fprintln(w, "  --version <tool=ver>    Scanner version metadata (repeatable)")
	fmt.Fprintln(w, "  --run-rules             Evaluate built-in rules pack if enabled in policy")
	fmt.Fprintln(w, "  --write-policy          Write starter .ratchet.yml if it does not exist")
	fmt.Fprintln(w, "  --force                 Overwrite existing baseline file")
	fmt.Fprintln(w, "  --json                  Emit structured JSON summary")
}

func runBaselineInit(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("baseline init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		targetFlag      string
		outFlag         string
		policyFlag      string
		inputsFlag      stringSliceFlag
		versionsFlag    stringSliceFlag
		runRulesFlag    bool
		writePolicyFlag bool
		forceFlag       bool
		jsonFlag        bool
	)

	fs.StringVar(&targetFlag, "target", "main", "target branch")
	fs.StringVar(&outFlag, "out", ".github/ratchet/baseline.json", "output baseline path")
	fs.StringVar(&policyFlag, "policy", policy.DefaultPolicyPath, "policy path")
	fs.Var(&inputsFlag, "input", "scanner input (<tool>=<path> or <tool>:<format>=<path>)")
	fs.Var(&versionsFlag, "version", "scanner version (<tool>=<version>)")
	fs.BoolVar(&runRulesFlag, "run-rules", false, "evaluate built-in rules pack")
	fs.BoolVar(&writePolicyFlag, "write-policy", false, "write starter .ratchet.yml if missing")
	fs.BoolVar(&forceFlag, "force", false, "overwrite existing baseline")
	fs.BoolVar(&jsonFlag, "json", false, "output JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printBaselineUsage(stdout)
			return model.ExitPass
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for baseline init\n", fs.Arg(0))
		return model.ExitConfigError
	}
	if err := gitctx.ValidateGitRef(targetFlag); err != nil {
		fmt.Fprintf(stderr, "error: invalid --target %q: %v\n", targetFlag, err)
		return model.ExitConfigError
	}

	inputs, err := parseToolInputs(inputsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	explicitVersions, err := parseVersionFlags(versionsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}

	repoRoot, err := resolveWorkspaceRoot()
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to resolve workspace root: %v\n", err)
		return model.ExitConfigError
	}

	cleanOut, outPath, err := resolveSafePathInRoot(repoRoot, outFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --out path %q: %v\n", outFlag, err)
		return model.ExitConfigError
	}

	if _, err := os.Lstat(outPath); err == nil {
		if !forceFlag {
			fmt.Fprintf(stderr, "error: baseline already exists at %q (pass --force to overwrite)\n", cleanOut)
			return model.ExitConfigError
		}
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(stderr, "error: failed to inspect %q: %v\n", cleanOut, err)
		return model.ExitInternalError
	}

	pol, policyPath, policyExists, code := loadOptionalPolicy(repoRoot, policyFlag, stderr)
	if code != model.ExitPass {
		return code
	}

	if writePolicyFlag && !policyExists {
		if err := emit.WriteArtifactFile(policyPath, []byte(starterPolicyYAML)); err != nil {
			fmt.Fprintf(stderr, "error: failed to write starter policy %q: %v\n", policyFlag, err)
			return model.ExitInternalError
		}
		pol, err = policy.ReadPolicyFile(policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to re-read starter policy %q: %v\n", policyFlag, err)
			return policy.ExitCodeForError(err)
		}
	}

	allFindings, scannerVersions, code := ingestToolInputs(repoRoot, pol, inputs, stderr)
	if code != model.ExitPass {
		return code
	}

	if runRulesFlag && pol.RulePackConfig().AnyEnabled() {
		sarifBytes, err := rules.EvaluateToSARIF(repoRoot, pol.RulePackConfig())
		if err != nil {
			fmt.Fprintf(stderr, "error: built-in rules evaluation failed: %v\n", err)
			return model.ExitScannerError
		}
		limits, err := pol.ResolvedLimits()
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid policy limits: %v\n", err)
			return model.ExitConfigError
		}
		parsedRules, err := ingest.ParseAuto(sarifBytes, "sarif", ingest.DefaultParseOptions(repoRoot, limits))
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to parse built-in rules SARIF: %v\n", err)
			return ingest.ExitCodeForError(err)
		}
		for k, v := range parsedRules.ScannerVersions {
			if strings.TrimSpace(v) != "" {
				scannerVersions[k] = v
			}
		}
		for _, f := range parsedRules.Findings {
			if !pol.IsExcluded(f.File) {
				allFindings = append(allFindings, f)
			}
		}
	}

	for tool, ver := range explicitVersions {
		scannerVersions[tool] = ver
	}

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	entries, err := baseline.EntriesFromFindings(allFindings, nowUTC)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to build baseline entries: %v\n", err)
		return model.ExitInternalError
	}

	bf, err := baseline.BuildBaseline("", scannerVersions, entries)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to build baseline: %v\n", err)
		return model.ExitInternalError
	}

	raw, err := baseline.MarshalBaseline(bf)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to encode baseline: %v\n", err)
		return model.ExitInternalError
	}

	if err := emit.WriteArtifactFile(outPath, raw); err != nil {
		fmt.Fprintf(stderr, "error: failed to write baseline %q: %v\n", cleanOut, err)
		return model.ExitInternalError
	}

	tools := collectEntryTools(bf.Entries)
	summary := baselineInitSummary{
		Status:        "initialized",
		BaselinePath:  cleanOut,
		EntryCount:    bf.EntryCount,
		TotalFindings: totalEntryFindings(bf.Entries),
		IntegrityHash: bf.IntegrityHash,
		Tools:         tools,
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
		"baseline initialized: path=%s entries=%d total_findings=%d tools=%s integrity_hash=%s\n",
		summary.BaselinePath,
		summary.EntryCount,
		summary.TotalFindings,
		strings.Join(summary.Tools, ","),
		summary.IntegrityHash,
	)
	return model.ExitPass
}

// parseToolInputs parses repeatable --input values of the form <tool>=<path> or <tool>:<format>=<path>.
func parseToolInputs(rawInputs []string) ([]toolInputSpec, error) {
	specs := make([]toolInputSpec, 0, len(rawInputs))
	for _, raw := range rawInputs {
		left, inputPath, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("malformed --input %q: expected <tool>=<path> or <tool>:<format>=<path>", raw)
		}
		inputPath = strings.TrimSpace(inputPath)
		if inputPath == "" {
			return nil, fmt.Errorf("malformed --input %q: empty file path", raw)
		}

		var toolName, format string
		if toolPart, formatPart, hasColon := strings.Cut(left, ":"); hasColon {
			toolName = strings.ToLower(strings.TrimSpace(toolPart))
			format = strings.ToLower(strings.TrimSpace(formatPart))
			if toolName == "" || format == "" {
				return nil, fmt.Errorf("malformed --input %q: empty tool or format", raw)
			}
		} else {
			rawTool := strings.ToLower(strings.TrimSpace(left))
			if rawTool == "" {
				return nil, fmt.Errorf("malformed --input %q: empty tool name", raw)
			}
			if strings.HasSuffix(rawTool, "-json") {
				base := strings.TrimSuffix(rawTool, "-json")
				if base == "" {
					return nil, fmt.Errorf("malformed --input %q: empty base tool name", raw)
				}
				toolName = base
				format = rawTool
			} else {
				toolName = rawTool
				format = "sarif"
			}
		}

		switch format {
		case "sarif", "checkov-json", "trivy-json", "gitleaks-json":
		default:
			return nil, fmt.Errorf("unsupported format %q in --input %q", format, raw)
		}

		specs = append(specs, toolInputSpec{
			ToolOverride: toolName,
			Format:       format,
			Path:         inputPath,
		})
	}
	return specs, nil
}

func parseVersionFlags(rawVersions []string) (map[string]string, error) {
	out := make(map[string]string, len(rawVersions))
	for _, raw := range rawVersions {
		tool, ver, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("malformed --version %q: expected <tool>=<version>", raw)
		}
		tool = strings.ToLower(strings.TrimSpace(tool))
		ver = strings.TrimSpace(ver)
		if tool == "" || ver == "" {
			return nil, fmt.Errorf("malformed --version %q: empty tool or version", raw)
		}
		out[tool] = ver
	}
	return out, nil
}

func resolveWorkspaceRoot() (string, error) {
	if repo, err := gitctx.OpenRepo("."); err == nil && repo.Root() != "" {
		return repo.Root(), nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(wd); err == nil {
		return resolved, nil
	}
	return wd, nil
}

func resolveSafePathInRoot(repoRoot, rawRel string) (string, string, error) {
	cleanRel, err := ingest.SanitizeArtifactPath(rawRel)
	if err != nil {
		return "", "", err
	}
	fullPath := filepath.Join(repoRoot, filepath.FromSlash(cleanRel))

	evalRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		evalRoot = filepath.Clean(repoRoot)
	}

	probe := fullPath
	for {
		if _, err := os.Lstat(probe); err == nil {
			evalProbe, err := filepath.EvalSymlinks(probe)
			if err != nil {
				return "", "", err
			}
			rel, err := filepath.Rel(evalRoot, evalProbe)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return "", "", fmt.Errorf("%w: path %q escapes repository root via symlink", ingest.ErrPathTraversal, rawRel)
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}

	return cleanRel, fullPath, nil
}

func loadOptionalPolicy(repoRoot, policyFlag string, stderr io.Writer) (policy.Policy, string, bool, model.ExitCode) {
	_, policyPath, err := resolveSafePathInRoot(repoRoot, policyFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --policy path %q: %v\n", policyFlag, err)
		return policy.Policy{}, "", false, model.ExitConfigError
	}

	if _, err := os.Lstat(policyPath); err != nil {
		if os.IsNotExist(err) {
			return policy.DefaultPolicy(), policyPath, false, model.ExitPass
		}
		fmt.Fprintf(stderr, "error: failed to inspect policy %q: %v\n", policyFlag, err)
		return policy.Policy{}, "", false, model.ExitConfigError
	}

	pol, err := policy.ReadPolicyFile(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read policy %q: %v\n", policyFlag, err)
		return policy.Policy{}, "", true, policy.ExitCodeForError(err)
	}
	return pol, policyPath, true, model.ExitPass
}

func ingestToolInputs(
	repoRoot string,
	pol policy.Policy,
	inputs []toolInputSpec,
	stderr io.Writer,
) ([]model.Finding, map[string]string, model.ExitCode) {
	limits, err := pol.ResolvedLimits()
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid policy limits: %v\n", err)
		return nil, nil, model.ExitConfigError
	}

	baseOpts := ingest.DefaultParseOptions(repoRoot, limits)
	findings := make([]model.Finding, 0)
	scannerVersions := make(map[string]string)

	for _, inp := range inputs {
		inputPath := inp.Path
		if !filepath.IsAbs(inputPath) {
			if _, statErr := os.Stat(inputPath); statErr != nil {
				candidate := filepath.Join(repoRoot, filepath.FromSlash(inputPath))
				if _, candErr := os.Stat(candidate); candErr == nil {
					inputPath = candidate
				}
			}
		}

		data, err := ingest.ReadBoundedFile(inputPath, limits.MaxSARIFBytes)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to read input %q for tool %q: %v\n", inp.Path, inp.ToolOverride, err)
			return nil, nil, ingest.ExitCodeForError(err)
		}

		opts := baseOpts
		opts.ToolOverride = inp.ToolOverride
		parsed, err := ingest.ParseAuto(data, inp.Format, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to parse input %q (%s) for tool %q: %v\n", inp.Path, inp.Format, inp.ToolOverride, err)
			return nil, nil, ingest.ExitCodeForError(err)
		}

		for k, v := range parsed.ScannerVersions {
			if strings.TrimSpace(v) != "" {
				scannerVersions[strings.ToLower(strings.TrimSpace(k))] = v
			}
		}
		for _, f := range parsed.Findings {
			if !pol.IsExcluded(f.File) {
				findings = append(findings, f)
			}
		}
	}

	return findings, scannerVersions, model.ExitPass
}

func collectEntryTools(entries []model.BaselineEntry) []string {
	seen := make(map[string]bool)
	for _, e := range entries {
		seen[e.Tool] = true
	}
	tools := make([]string, 0, len(seen))
	for t := range seen {
		tools = append(tools, t)
	}
	slices.Sort(tools)
	return tools
}

func totalEntryFindings(entries []model.BaselineEntry) int {
	total := 0
	for _, e := range entries {
		total += e.Count
	}
	return total
}
