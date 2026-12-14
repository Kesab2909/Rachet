package match

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
)

// UnconsumedSlot represents baseline debt capacity remaining unconsumed after Pass 1 and Pass 2.
type UnconsumedSlot struct {
	Entry              model.BaselineEntry
	UnconsumedCount    int
	WasRenamed         bool
	OriginalFile       string
	OriginalPrimaryKey model.PrimaryKey
}

// MatchResult contains the complete deterministic classification of current findings
// and any unconsumed baseline capacity.
type MatchResult struct {
	Records              []model.MatchRecord
	UnconsumedBaseline   []UnconsumedSlot
	LegacyCount          int
	LegacyModifiedCount  int
	NewCount             int
	UnconsumedTotalCount int
}

// MatchAll executes Ratchet's three-pass deterministic matching pipeline:
//   - Pass 1: Exact (PrimaryKey, DetailHash) -> ClassLegacy
//   - Pass 2: Residual PrimaryKey pairing -> ClassLegacyModified (with severity escalation check)
//   - Pass 3: Unpaired findings -> ClassNew; unconsumed baseline slots -> UnconsumedBaseline
func MatchAll(findings []model.Finding, baselineEntries []gitctx.RemappedBaselineEntry) (MatchResult, error) {
	p1, err := RunPass1(findings, baselineEntries)
	if err != nil {
		return MatchResult{}, err
	}

	grouped := make(map[model.PrimaryKey][]model.Finding)
	for _, f := range p1.UnmatchedFindings {
		grouped[f.PrimaryKey] = append(grouped[f.PrimaryKey], f)
	}

	keys := make([]model.PrimaryKey, 0, len(grouped))
	for pk := range grouped {
		keys = append(keys, pk)
	}
	slices.Sort(keys)

	records := make([]model.MatchRecord, 0, len(findings))
	records = append(records, p1.MatchedRecords...)

	legacyModifiedCount := 0
	newCount := 0

	for _, pk := range keys {
		groupFindings := grouped[pk]
		slices.SortFunc(groupFindings, comparePass2Findings)

		slots := p1.RemainingByPrimaryKey[pk]
		var unitSlots []*BaselineSlot
		for _, slot := range slots {
			for c := 0; c < slot.RemainingCount; c++ {
				unitSlots = append(unitSlots, slot)
			}
		}

		paired := min(len(groupFindings), len(unitSlots))
		for i := 0; i < paired; i++ {
			f := groupFindings[i]
			slot := unitSlots[i]
			slot.RemainingCount--

			escalated := false
			if slot.Entry.Severity.IsValid() && f.Severity.IsValid() {
				esc, err := f.Severity.EscalatedOver(slot.Entry.Severity)
				if err != nil {
					return MatchResult{}, fmt.Errorf("severity escalation check failed: %w", err)
				}
				escalated = esc
			}

			entryCopy := slot.Entry
			records = append(records, model.MatchRecord{
				Finding:           f,
				Classification:    model.ClassLegacyModified,
				BaselineEntry:     &entryCopy,
				SeverityEscalated: escalated,
				Blocking:          false,
			})
			legacyModifiedCount++
		}

		for i := paired; i < len(groupFindings); i++ {
			records = append(records, model.MatchRecord{
				Finding:        groupFindings[i],
				Classification: model.ClassNew,
				BaselineEntry:  nil,
				Blocking:       false,
			})
			newCount++
		}
	}

	var unconsumed []UnconsumedSlot
	unconsumedTotal := 0
	for _, bucket := range p1.RemainingByPrimaryKey {
		for _, slot := range bucket {
			if slot.RemainingCount > 0 {
				unconsumed = append(unconsumed, UnconsumedSlot{
					Entry:              slot.Entry,
					UnconsumedCount:    slot.RemainingCount,
					WasRenamed:         slot.WasRenamed,
					OriginalFile:       slot.OriginalFile,
					OriginalPrimaryKey: slot.OriginalPrimaryKey,
				})
				unconsumedTotal += slot.RemainingCount
			}
		}
	}

	slices.SortFunc(unconsumed, func(a, b UnconsumedSlot) int {
		return model.CompareBaselineEntries(a.Entry, b.Entry)
	})
	slices.SortFunc(records, func(a, b model.MatchRecord) int {
		return model.CompareFindings(a.Finding, b.Finding)
	})

	return MatchResult{
		Records:              records,
		UnconsumedBaseline:   unconsumed,
		LegacyCount:          p1.Pass1MatchedCount,
		LegacyModifiedCount:  legacyModifiedCount,
		NewCount:             newCount,
		UnconsumedTotalCount: unconsumedTotal,
	}, nil
}

// ApplyPolicyBlocking evaluates Blocking on each MatchRecord using per-tool modes (or defaultMode)
// and failOn threshold, returning a new slice and the total blocking count.
func ApplyPolicyBlocking(
	records []model.MatchRecord,
	toolModes map[string]model.Mode,
	defaultMode model.Mode,
	failOn model.Severity,
) ([]model.MatchRecord, int, error) {
	if !defaultMode.IsValid() {
		return nil, 0, fmt.Errorf("invalid default mode %q", defaultMode)
	}
	if !failOn.IsValid() {
		return nil, 0, fmt.Errorf("invalid failOn severity %q", failOn)
	}

	out := make([]model.MatchRecord, len(records))
	blockingCount := 0

	for i, rec := range records {
		mode := defaultMode
		if toolModes != nil {
			if m, ok := toolModes[rec.Finding.Tool]; ok {
				mode = m
			}
		}
		blocking, err := rec.Classification.IsBlocking(mode, rec.Finding.Severity, failOn, rec.SeverityEscalated)
		if err != nil {
			return nil, 0, err
		}
		rec.Blocking = blocking
		if blocking {
			blockingCount++
		}
		out[i] = rec
	}

	return out, blockingCount, nil
}

func comparePass2Findings(a, b model.Finding) int {
	if c := model.CompareSpans(a.Span, b.Span); c != 0 {
		return c
	}
	if c := cmp.Compare(a.DetailHash, b.DetailHash); c != 0 {
		return c
	}
	return cmp.Compare(a.Message, b.Message)
}
