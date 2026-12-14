package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/Kesab2909/ratchet/internal/model"
)

// DecisionFindingDigest captures the canonical finding fields included in decision_hash.
type DecisionFindingDigest struct {
	PrimaryKey   model.PrimaryKey `json:"primary_key"`
	DetailHash   model.DetailHash `json:"detail_hash"`
	Severity     model.Severity   `json:"severity"`
	Blocking     bool             `json:"blocking"`
	WaiverTicket string           `json:"waiver_ticket,omitempty"`
	StartLine    int              `json:"start_line,omitempty"`
	StartCol     int              `json:"start_col,omitempty"`
}

// DecisionResolvedDigest captures the canonical resolved-debt fields included in decision_hash.
type DecisionResolvedDigest struct {
	PrimaryKey  model.PrimaryKey      `json:"primary_key"`
	DetailHash  model.DetailHash      `json:"detail_hash"`
	Count       int                   `json:"count"`
	Disposition model.DebtDisposition `json:"disposition"`
}

// DecisionHashInput contains the exact canonical decision subset required by Invariant 8.
// Ephemeral run metadata (timestamps, RunURL, durations) is explicitly excluded.
type DecisionHashInput struct {
	TargetTreeSHA         string                   `json:"target_tree_sha"`
	HeadTreeSHA           string                   `json:"head_tree_sha"`
	PolicyHash            string                   `json:"policy_hash"`
	BaselineIntegrityHash string                   `json:"baseline_integrity_hash"`
	ScannerVersions       map[string]string        `json:"scanner_versions"`
	Verdict               string                   `json:"verdict"`
	ExitCode              model.ExitCode           `json:"exit_code"`
	NewRegressions        []DecisionFindingDigest  `json:"new_regressions"`
	LegacyModified        []DecisionFindingDigest  `json:"legacy_modified"`
	ResolvedDebt          []DecisionResolvedDigest `json:"resolved_debt"`
}

// ComputeDecisionHash normalizes nil slices/maps, sorts all collections deterministically,
// encodes canonical JSON, and returns the lowercase 64-character SHA-256 hex digest.
func ComputeDecisionHash(in DecisionHashInput) (string, error) {
	scanners := make(map[string]string, len(in.ScannerVersions))
	for k, v := range in.ScannerVersions {
		scanners[k] = v
	}

	newRegs := make([]DecisionFindingDigest, len(in.NewRegressions))
	copy(newRegs, in.NewRegressions)
	slices.SortFunc(newRegs, compareFindingDigests)

	legMod := make([]DecisionFindingDigest, len(in.LegacyModified))
	copy(legMod, in.LegacyModified)
	slices.SortFunc(legMod, compareFindingDigests)

	resolved := make([]DecisionResolvedDigest, len(in.ResolvedDebt))
	copy(resolved, in.ResolvedDebt)
	slices.SortFunc(resolved, compareResolvedDigests)

	normalized := DecisionHashInput{
		TargetTreeSHA:         in.TargetTreeSHA,
		HeadTreeSHA:           in.HeadTreeSHA,
		PolicyHash:            in.PolicyHash,
		BaselineIntegrityHash: in.BaselineIntegrityHash,
		ScannerVersions:       scanners,
		Verdict:               in.Verdict,
		ExitCode:              in.ExitCode,
		NewRegressions:        newRegs,
		LegacyModified:        legMod,
		ResolvedDebt:          resolved,
	}

	raw, err := model.CanonicalJSON(normalized)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func compareFindingDigests(a, b DecisionFindingDigest) int {
	if c := cmp.Compare(a.PrimaryKey, b.PrimaryKey); c != 0 {
		return c
	}
	if c := cmp.Compare(a.DetailHash, b.DetailHash); c != 0 {
		return c
	}
	if c := cmp.Compare(a.StartLine, b.StartLine); c != 0 {
		return c
	}
	if c := cmp.Compare(a.StartCol, b.StartCol); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Severity, b.Severity); c != 0 {
		return c
	}
	if a.Blocking != b.Blocking {
		if a.Blocking {
			return -1
		}
		return 1
	}
	return cmp.Compare(a.WaiverTicket, b.WaiverTicket)
}

func compareResolvedDigests(a, b DecisionResolvedDigest) int {
	if c := cmp.Compare(a.PrimaryKey, b.PrimaryKey); c != 0 {
		return c
	}
	if c := cmp.Compare(a.DetailHash, b.DetailHash); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Disposition, b.Disposition); c != 0 {
		return c
	}
	return cmp.Compare(a.Count, b.Count)
}
