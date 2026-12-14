package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"github.com/Kesab2909/ratchet/internal/ingest"
)

// R001Config configures the optional OIDC mutable-sub rule (off by default).
type R001Config struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

// R004Config configures the optional uncontained AI agent rule (off by default).
type R004Config struct {
	Enabled     bool     `json:"enabled" yaml:"enabled"`
	Containment []string `json:"containment" yaml:"containment"`
}

// RulePackConfig configures Ratchet's built-in rule pack.
type RulePackConfig struct {
	R001 R001Config `json:"r001" yaml:"r001"`
	R004 R004Config `json:"r004" yaml:"r004"`
}

// AnyEnabled reports whether at least one built-in rule is enabled.
func (c RulePackConfig) AnyEnabled() bool {
	return c.R001.Enabled || c.R004.Enabled
}

type sarifDocument struct {
	Version string         `json:"version"`
	Runs    []sarifRunItem `json:"runs"`
}

type sarifRunItem struct {
	Tool    sarifToolItem     `json:"tool"`
	Results []sarifResultItem `json:"results"`
}

type sarifToolItem struct {
	Driver sarifDriverItem `json:"driver"`
}

type sarifDriverItem struct {
	Name    string          `json:"name"`
	Version string          `json:"version,omitempty"`
	Rules   []sarifRuleItem `json:"rules,omitempty"`
}

type sarifRuleItem struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name"`
	ShortDescription     sarifText        `json:"shortDescription"`
	FullDescription      sarifText        `json:"fullDescription"`
	Help                 sarifText        `json:"help"`
	DefaultConfiguration sarifRuleDefault `json:"defaultConfiguration"`
	Properties           map[string]any   `json:"properties,omitempty"`
}

type sarifRuleDefault struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResultItem struct {
	RuleID    string              `json:"ruleId"`
	Level     string              `json:"level"`
	Message   sarifText           `json:"message"`
	Locations []sarifLocationItem `json:"locations"`
}

type sarifLocationItem struct {
	PhysicalLocation sarifPhysicalItem  `json:"physicalLocation"`
	LogicalLocations []sarifLogicalItem `json:"logicalLocations,omitempty"`
}

type sarifPhysicalItem struct {
	ArtifactLocation sarifArtifactItem `json:"artifactLocation"`
	Region           sarifRegionItem   `json:"region"`
}

type sarifArtifactItem struct {
	URI string `json:"uri"`
}

type sarifRegionItem struct {
	StartLine int        `json:"startLine"`
	Snippet   *sarifText `json:"snippet,omitempty"`
}

type sarifLogicalItem struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

// EvaluateToSARIF evaluates enabled built-in rules against repoRoot and emits a SARIF 2.1.0 JSON document.
func EvaluateToSARIF(repoRoot string, cfg RulePackConfig) ([]byte, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, fmt.Errorf("rules evaluation: repoRoot must not be empty")
	}
	info, err := os.Stat(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("rules evaluation: stat repoRoot %q: %w", repoRoot, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rules evaluation: repoRoot %q is not a directory", repoRoot)
	}

	rulesList := make([]sarifRuleItem, 0, 2)
	if cfg.R001.Enabled {
		rulesList = append(rulesList, r001RuleDescriptor())
	}
	if cfg.R004.Enabled {
		rulesList = append(rulesList, r004RuleDescriptor())
	}

	results := make([]sarifResultItem, 0)
	if cfg.AnyEnabled() {
		if cfg.R001.Enabled {
			r1, err := evaluateR001(repoRoot)
			if err != nil {
				return nil, err
			}
			results = append(results, r1...)
		}
		if cfg.R004.Enabled {
			r4, err := evaluateR004(repoRoot, cfg.R004)
			if err != nil {
				return nil, err
			}
			results = append(results, r4...)
		}
	}

	slices.SortFunc(results, compareSARIFResults)

	doc := sarifDocument{
		Version: "2.1.0",
		Runs: []sarifRunItem{
			{
				Tool: sarifToolItem{
					Driver: sarifDriverItem{
						Name:    "ratchet-rules",
						Version: buildinfo.Current().Version,
						Rules:   rulesList,
					},
				},
				Results: results,
			},
		},
	}
	return json.Marshal(doc)
}

// Evaluate runs enabled built-in rules and ingests the resulting SARIF 2.1.0 document through ingest.ParseSARIF.
func Evaluate(repoRoot string, cfg RulePackConfig, opts ingest.ParseOptions) (ingest.ParsedSARIF, error) {
	sarifBytes, err := EvaluateToSARIF(repoRoot, cfg)
	if err != nil {
		return ingest.ParsedSARIF{}, err
	}

	opts.ToolOverride = "ratchet-rules"
	opts.RepoRoot = repoRoot
	parsed, err := ingest.ParseSARIF(bytes.NewReader(sarifBytes), opts)
	if err != nil {
		return ingest.ParsedSARIF{}, err
	}
	if parsed == nil {
		return ingest.ParsedSARIF{}, nil
	}
	return *parsed, nil
}

func compareSARIFResults(a, b sarifResultItem) int {
	if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
		return c
	}
	var ua, ub string
	var la, lb int
	var lca, lcb string
	if len(a.Locations) > 0 {
		ua = a.Locations[0].PhysicalLocation.ArtifactLocation.URI
		la = a.Locations[0].PhysicalLocation.Region.StartLine
		if len(a.Locations[0].LogicalLocations) > 0 {
			lca = a.Locations[0].LogicalLocations[0].FullyQualifiedName
		}
	}
	if len(b.Locations) > 0 {
		ub = b.Locations[0].PhysicalLocation.ArtifactLocation.URI
		lb = b.Locations[0].PhysicalLocation.Region.StartLine
		if len(b.Locations[0].LogicalLocations) > 0 {
			lcb = b.Locations[0].LogicalLocations[0].FullyQualifiedName
		}
	}
	if c := cmp.Compare(ua, ub); c != 0 {
		return c
	}
	if c := cmp.Compare(la, lb); c != 0 {
		return c
	}
	if c := cmp.Compare(lca, lcb); c != 0 {
		return c
	}
	return cmp.Compare(a.Message.Text, b.Message.Text)
}

func collectWorkspaceFiles(repoRoot string, matcher func(relPath string) bool) ([]string, error) {
	absRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		return nil, err
	}

	var files []string
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
		}

		if d.Type()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return fmt.Errorf("%w: invalid symlink %q: %v", ingest.ErrPathTraversal, path, err)
			}
			relCheck, err := filepath.Rel(absRoot, resolved)
			if err != nil || !filepath.IsLocal(relCheck) {
				return fmt.Errorf("%w: symlink %q escapes repo root", ingest.ErrPathTraversal, path)
			}
			return nil
		}

		if d.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(absRoot, path)
		if err != nil || !filepath.IsLocal(rel) {
			return nil
		}
		relPOSIX := filepath.ToSlash(rel)
		if matcher != nil && !matcher(relPOSIX) {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > ingest.MaxYAMLBytes {
			return fmt.Errorf("%w: %s exceeds %d bytes", ingest.ErrPayloadTooLarge, relPOSIX, ingest.MaxYAMLBytes)
		}

		files = append(files, relPOSIX)
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.Sort(files)
	return files, nil
}

func readWorkspaceFileBounded(repoRoot, relPOSIX string) ([]byte, error) {
	absRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(absRoot, filepath.FromSlash(relPOSIX))
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, err
	}
	relCheck, err := filepath.Rel(absRoot, resolved)
	if err != nil || !filepath.IsLocal(relCheck) || relCheck == "." {
		return nil, fmt.Errorf("%w: path %q escapes repo root", ingest.ErrPathTraversal, relPOSIX)
	}
	return ingest.ReadBoundedFile(resolved, ingest.MaxYAMLBytes)
}

func isWorkflowFile(relPOSIX string) bool {
	if !strings.HasPrefix(relPOSIX, ".github/workflows/") {
		return false
	}
	rest := strings.TrimPrefix(relPOSIX, ".github/workflows/")
	if strings.Contains(rest, "/") {
		return false
	}
	lower := strings.ToLower(rest)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

func isTerraformFile(relPOSIX string) bool {
	return strings.HasSuffix(strings.ToLower(relPOSIX), ".tf")
}
