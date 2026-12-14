package baseline

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/Kesab2909/ratchet/internal/model"
)

// ErrBaselineNotSubset indicates the PR baseline violates Invariant 2 (B_PR <= B_merge_base).
var ErrBaselineNotSubset = errors.New("PR baseline violates monotonic merge-base subset invariant")

// SubsetViolation describes a single monotonic subset invariant violation.
type SubsetViolation struct {
	PrimaryKey     model.PrimaryKey
	Reason         string
	MergeBaseCount int
	PRCount        int
	Detail         string
}

// SubsetCheckResult summarizes the outcome and deltas of a monotonic subset check.
type SubsetCheckResult struct {
	IsSubset            bool
	MergeBaseTotalCount int
	PRTotalCount        int
	NetDelta            int
	TightenedKeys       []model.PrimaryKey
	ModifiedDetailKeys  []model.PrimaryKey
	Violations          []SubsetViolation
}

// VerifyMonotonicSubset enforces Invariant 2: prBaseline must be a strict monotonic subset
// of mergeBaseBaseline by (PrimaryKey, count), allowing only verified legacy-modified detail_hash updates.
func VerifyMonotonicSubset(
	prBaseline BaselineFile,
	mergeBaseBaseline BaselineFile,
	allowedModifiedDetailHashes map[model.PrimaryKey]map[model.DetailHash]bool,
) (SubsetCheckResult, error) {
	if err := prBaseline.Verify(); err != nil {
		return SubsetCheckResult{}, fmt.Errorf("PR baseline verification failed: %w", err)
	}
	if err := mergeBaseBaseline.Verify(); err != nil {
		return SubsetCheckResult{}, fmt.Errorf("merge-base baseline verification failed: %w", err)
	}

	baseCounts := make(map[model.PrimaryKey]int)
	baseHashes := make(map[model.PrimaryKey]map[model.DetailHash]bool)
	mergeBaseTotal := 0
	for _, entry := range mergeBaseBaseline.Entries {
		baseCounts[entry.PrimaryKey] += entry.Count
		mergeBaseTotal += entry.Count
		if baseHashes[entry.PrimaryKey] == nil {
			baseHashes[entry.PrimaryKey] = make(map[model.DetailHash]bool)
		}
		baseHashes[entry.PrimaryKey][entry.DetailHash] = true
	}

	prCounts := make(map[model.PrimaryKey]int)
	prHashes := make(map[model.PrimaryKey]map[model.DetailHash]bool)
	prTotal := 0
	for _, entry := range prBaseline.Entries {
		prCounts[entry.PrimaryKey] += entry.Count
		prTotal += entry.Count
		if prHashes[entry.PrimaryKey] == nil {
			prHashes[entry.PrimaryKey] = make(map[model.DetailHash]bool)
		}
		prHashes[entry.PrimaryKey][entry.DetailHash] = true
	}

	prKeys := make([]model.PrimaryKey, 0, len(prCounts))
	for pk := range prCounts {
		prKeys = append(prKeys, pk)
	}
	slices.Sort(prKeys)

	var violations []SubsetViolation
	modifiedSet := make(map[model.PrimaryKey]bool)

	for _, pk := range prKeys {
		baseCnt := baseCounts[pk]
		prCnt := prCounts[pk]

		if baseCnt == 0 {
			violations = append(violations, SubsetViolation{
				PrimaryKey:     pk,
				Reason:         "unapproved_primary_key",
				MergeBaseCount: 0,
				PRCount:        prCnt,
				Detail:         "primary_key does not exist in merge-base baseline",
			})
			continue
		}

		if prCnt > baseCnt {
			violations = append(violations, SubsetViolation{
				PrimaryKey:     pk,
				Reason:         "count_inflated",
				MergeBaseCount: baseCnt,
				PRCount:        prCnt,
				Detail:         fmt.Sprintf("PR count %d exceeds merge-base count %d", prCnt, baseCnt),
			})
		}

		dhs := make([]model.DetailHash, 0, len(prHashes[pk]))
		for dh := range prHashes[pk] {
			dhs = append(dhs, dh)
		}
		slices.Sort(dhs)

		for _, dh := range dhs {
			if baseHashes[pk][dh] {
				continue
			}
			if allowedModifiedDetailHashes != nil && allowedModifiedDetailHashes[pk][dh] {
				modifiedSet[pk] = true
				continue
			}
			violations = append(violations, SubsetViolation{
				PrimaryKey:     pk,
				Reason:         "unverified_detail_hash",
				MergeBaseCount: baseCnt,
				PRCount:        prCnt,
				Detail:         fmt.Sprintf("detail_hash %s not in merge-base or observed legacy-modified findings", dh),
			})
		}
	}

	baseKeys := make([]model.PrimaryKey, 0, len(baseCounts))
	for pk := range baseCounts {
		baseKeys = append(baseKeys, pk)
	}
	slices.Sort(baseKeys)

	var tightenedKeys []model.PrimaryKey
	for _, pk := range baseKeys {
		if prCounts[pk] < baseCounts[pk] {
			tightenedKeys = append(tightenedKeys, pk)
		}
	}

	modifiedKeys := make([]model.PrimaryKey, 0, len(modifiedSet))
	for pk := range modifiedSet {
		modifiedKeys = append(modifiedKeys, pk)
	}
	slices.Sort(modifiedKeys)

	result := SubsetCheckResult{
		IsSubset:            len(violations) == 0,
		MergeBaseTotalCount: mergeBaseTotal,
		PRTotalCount:        prTotal,
		NetDelta:            prTotal - mergeBaseTotal,
		TightenedKeys:       tightenedKeys,
		ModifiedDetailKeys:  modifiedKeys,
		Violations:          violations,
	}

	if len(violations) > 0 {
		slices.SortFunc(result.Violations, func(a, b SubsetViolation) int {
			if c := cmp.Compare(a.PrimaryKey, b.PrimaryKey); c != 0 {
				return c
			}
			if c := cmp.Compare(a.Reason, b.Reason); c != 0 {
				return c
			}
			return cmp.Compare(a.Detail, b.Detail)
		})
		first := result.Violations[0]
		return result, fmt.Errorf("%w: %d violation(s) (first: %s - %s)", ErrBaselineNotSubset, len(result.Violations), first.PrimaryKey, first.Detail)
	}

	return result, nil
}

// AllowedModifiedHashesFromRecords extracts (PrimaryKey, DetailHash) pairs for all
// ClassLegacyModified match records so VerifyMonotonicSubset can permit verified edits.
func AllowedModifiedHashesFromRecords(records []model.MatchRecord) map[model.PrimaryKey]map[model.DetailHash]bool {
	out := make(map[model.PrimaryKey]map[model.DetailHash]bool)
	for _, rec := range records {
		if rec.Classification != model.ClassLegacyModified {
			continue
		}
		if out[rec.Finding.PrimaryKey] == nil {
			out[rec.Finding.PrimaryKey] = make(map[model.DetailHash]bool)
		}
		out[rec.Finding.PrimaryKey][rec.Finding.DetailHash] = true
	}
	return out
}
