package match

import (
	"fmt"
	"slices"
	"time"

	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
)

// ExactKey uniquely identifies a finding's (PrimaryKey, DetailHash) pair for Pass 1 exact matching.
type ExactKey struct {
	PrimaryKey model.PrimaryKey
	DetailHash model.DetailHash
}

// BaselineSlot tracks remaining unmatched multiplicity capacity for a single (PrimaryKey, DetailHash) entry.
type BaselineSlot struct {
	Entry              model.BaselineEntry
	RemainingCount     int
	WasRenamed         bool
	OriginalFile       string
	OriginalPrimaryKey model.PrimaryKey
}

// Pass1Result captures the outputs of Pass 1 exact matching and the residual state for Pass 2/3.
type Pass1Result struct {
	MatchedRecords        []model.MatchRecord
	UnmatchedFindings     []model.Finding
	RemainingByPrimaryKey map[model.PrimaryKey][]*BaselineSlot
	TotalBaselineCount    int
	Pass1MatchedCount     int
}

// RemappedFromEntries wraps raw BaselineEntry values into non-renamed RemappedBaselineEntry items.
func RemappedFromEntries(entries []model.BaselineEntry) []gitctx.RemappedBaselineEntry {
	out := make([]gitctx.RemappedBaselineEntry, len(entries))
	for i, e := range entries {
		out[i] = gitctx.RemappedBaselineEntry{
			Entry:      e,
			WasRenamed: false,
		}
	}
	return out
}

// NewBaselinePool validates all baseline entries, merges duplicate (PrimaryKey, DetailHash) records
// by summing Count, and returns a deterministically sorted slice of BaselineSlots and total count.
func NewBaselinePool(entries []gitctx.RemappedBaselineEntry) ([]*BaselineSlot, int, error) {
	byExact := make(map[ExactKey]*BaselineSlot, len(entries))
	totalCount := 0

	for i, item := range entries {
		if err := item.Entry.Validate(); err != nil {
			return nil, 0, fmt.Errorf("baseline entry[%d] invalid: %w", i, err)
		}

		totalCount += item.Entry.Count
		key := ExactKey{
			PrimaryKey: item.Entry.PrimaryKey,
			DetailHash: item.Entry.DetailHash,
		}

		if existing, ok := byExact[key]; ok {
			existing.Entry.Count += item.Entry.Count
			existing.RemainingCount += item.Entry.Count
			existing.Entry.FirstSeen = earlierRFC3339(existing.Entry.FirstSeen, item.Entry.FirstSeen)
			if existing.Entry.Severity == "" && item.Entry.Severity != "" {
				existing.Entry.Severity = item.Entry.Severity
			}
			if item.WasRenamed && !existing.WasRenamed {
				existing.WasRenamed = true
				existing.OriginalFile = item.OriginalFile
				existing.OriginalPrimaryKey = item.OriginalPrimaryKey
			}
			continue
		}

		byExact[key] = &BaselineSlot{
			Entry:              item.Entry,
			RemainingCount:     item.Entry.Count,
			WasRenamed:         item.WasRenamed,
			OriginalFile:       item.OriginalFile,
			OriginalPrimaryKey: item.OriginalPrimaryKey,
		}
	}

	slots := make([]*BaselineSlot, 0, len(byExact))
	for _, slot := range byExact {
		slots = append(slots, slot)
	}
	slices.SortFunc(slots, func(a, b *BaselineSlot) int {
		return model.CompareBaselineEntries(a.Entry, b.Entry)
	})

	return slots, totalCount, nil
}

// RunPass1 performs deterministic Pass 1 exact (PrimaryKey, DetailHash) matching
// against the baseline capacity pool without mutating caller-owned slices.
func RunPass1(findings []model.Finding, baselineEntries []gitctx.RemappedBaselineEntry) (Pass1Result, error) {
	sortedFindings := make([]model.Finding, len(findings))
	for i, f := range findings {
		if err := f.Validate(); err != nil {
			return Pass1Result{}, fmt.Errorf("finding[%d] invalid: %w", i, err)
		}
		sortedFindings[i] = f
	}
	slices.SortFunc(sortedFindings, model.CompareFindings)

	slots, totalCount, err := NewBaselinePool(baselineEntries)
	if err != nil {
		return Pass1Result{}, err
	}

	byExact := make(map[ExactKey]*BaselineSlot, len(slots))
	for _, slot := range slots {
		byExact[ExactKey{
			PrimaryKey: slot.Entry.PrimaryKey,
			DetailHash: slot.Entry.DetailHash,
		}] = slot
	}

	res := Pass1Result{
		MatchedRecords:        make([]model.MatchRecord, 0, len(sortedFindings)),
		UnmatchedFindings:     make([]model.Finding, 0),
		RemainingByPrimaryKey: make(map[model.PrimaryKey][]*BaselineSlot),
		TotalBaselineCount:    totalCount,
	}

	for _, f := range sortedFindings {
		key := ExactKey{
			PrimaryKey: f.PrimaryKey,
			DetailHash: f.DetailHash,
		}
		if slot, ok := byExact[key]; ok && slot.RemainingCount > 0 {
			slot.RemainingCount--
			entryCopy := slot.Entry
			res.MatchedRecords = append(res.MatchedRecords, model.MatchRecord{
				Finding:        f,
				Classification: model.ClassLegacy,
				BaselineEntry:  &entryCopy,
				Blocking:       false,
			})
			continue
		}
		res.UnmatchedFindings = append(res.UnmatchedFindings, f)
	}

	for _, slot := range slots {
		if slot.RemainingCount > 0 {
			pk := slot.Entry.PrimaryKey
			res.RemainingByPrimaryKey[pk] = append(res.RemainingByPrimaryKey[pk], slot)
		}
	}

	res.Pass1MatchedCount = len(res.MatchedRecords)
	return res, nil
}

func earlierRFC3339(a, b string) string {
	ta, errA := time.Parse(time.RFC3339, a)
	tb, errB := time.Parse(time.RFC3339, b)
	if errA == nil && errB == nil && tb.Before(ta) {
		return b
	}
	return a
}
