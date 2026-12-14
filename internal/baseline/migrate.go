package baseline

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

const (
	// DefaultMigrationMapPath is the canonical target-branch path for Ratchet migration maps.
	DefaultMigrationMapPath = ".github/ratchet/migration-map.json"
	// MigrationMapSchemaVersion is the supported schema_version for migration-map.json.
	MigrationMapSchemaVersion = "1"
)

var (
	ErrInvalidMigrationMap           = errors.New("invalid migration map")
	ErrMigrationMapIntegrityMismatch = errors.New("migration map integrity check failed")
	ErrMigrationCountMismatch        = errors.New("migration map count conservation check failed")
)

// MigrationMapping defines a 1-to-1 or many-to-1 PrimaryKey migration rule with conserved count.
type MigrationMapping struct {
	OldPrimaryKeys []model.PrimaryKey `json:"old_primary_keys"`
	NewPrimaryKey  model.PrimaryKey   `json:"new_primary_key"`
	ConservedCount int                `json:"conserved_count"`
	Reason         string             `json:"reason,omitempty"`
}

// MigrationMapFile represents the canonical .github/ratchet/migration-map.json document.
type MigrationMapFile struct {
	SchemaVersion  string             `json:"schema_version"`
	RatchetVersion string             `json:"ratchet_version"`
	MappingCount   int                `json:"mapping_count"`
	IntegrityHash  string             `json:"integrity_hash"`
	Mappings       []MigrationMapping `json:"mappings"`
}

// MigrationReport summarizes the results of automatic SARIF-guided baseline migration.
type MigrationReport struct {
	MappedCount        int
	UnmappedEntries    []model.BaselineEntry
	TotalBaselineCount int
}

// ComputeMigrationMapHash validates, canonicalizes, and hashes mappings into a 64-char SHA-256 hex digest.
func ComputeMigrationMapHash(mappings []MigrationMapping) (string, error) {
	sorted, err := canonicalizeMappings(mappings)
	if err != nil {
		return "", err
	}
	canonical, err := model.CanonicalJSON(sorted)
	if err != nil {
		return "", fmt.Errorf("%w: canonical JSON encoding failed: %v", ErrInvalidMigrationMap, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// BuildMigrationMap constructs a verified Schema v1 MigrationMapFile.
func BuildMigrationMap(ratchetVersion string, mappings []MigrationMapping) (MigrationMapFile, error) {
	sorted, err := canonicalizeMappings(mappings)
	if err != nil {
		return MigrationMapFile{}, err
	}
	canonical, err := model.CanonicalJSON(sorted)
	if err != nil {
		return MigrationMapFile{}, fmt.Errorf("%w: canonical JSON encoding failed: %v", ErrInvalidMigrationMap, err)
	}
	sum := sha256.Sum256(canonical)
	hash := hex.EncodeToString(sum[:])

	ver := strings.TrimSpace(ratchetVersion)
	if ver == "" {
		ver = buildinfo.Current().Version
	}

	return MigrationMapFile{
		SchemaVersion:  MigrationMapSchemaVersion,
		RatchetVersion: ver,
		MappingCount:   len(sorted),
		IntegrityHash:  hash,
		Mappings:       sorted,
	}, nil
}

// Verify enforces schema_version, mapping_count, canonical ordering, uniqueness, and integrity_hash.
func (mm MigrationMapFile) Verify() error {
	if mm.SchemaVersion != MigrationMapSchemaVersion {
		return fmt.Errorf("%w: got schema_version %q, want %q", ErrInvalidMigrationMap, mm.SchemaVersion, MigrationMapSchemaVersion)
	}
	if mm.MappingCount != len(mm.Mappings) {
		return fmt.Errorf("%w: mapping_count=%d does not match len(mappings)=%d", ErrMigrationMapIntegrityMismatch, mm.MappingCount, len(mm.Mappings))
	}

	seenOld := make(map[model.PrimaryKey]bool)
	seenNew := make(map[model.PrimaryKey]bool)

	for i, m := range mm.Mappings {
		if len(m.OldPrimaryKeys) == 0 {
			return fmt.Errorf("%w: mapping[%d] has empty old_primary_keys", ErrInvalidMigrationMap, i)
		}
		if m.ConservedCount < 1 {
			return fmt.Errorf("%w: mapping[%d] conserved_count must be >= 1, got %d", ErrInvalidMigrationMap, i, m.ConservedCount)
		}
		if _, _, _, _, err := m.NewPrimaryKey.Parse(); err != nil {
			return fmt.Errorf("%w: mapping[%d] invalid new_primary_key: %v", ErrInvalidMigrationMap, i, err)
		}
		if seenNew[m.NewPrimaryKey] {
			return fmt.Errorf("%w: duplicate new_primary_key %q", ErrInvalidMigrationMap, m.NewPrimaryKey)
		}
		seenNew[m.NewPrimaryKey] = true

		if i > 0 && cmp.Compare(mm.Mappings[i-1].NewPrimaryKey, m.NewPrimaryKey) >= 0 {
			return fmt.Errorf("%w: mappings not strictly sorted by new_primary_key at index %d", ErrInvalidMigrationMap, i)
		}

		for j, oldPK := range m.OldPrimaryKeys {
			if _, _, _, _, err := oldPK.Parse(); err != nil {
				return fmt.Errorf("%w: mapping[%d].old_primary_keys[%d] invalid: %v", ErrInvalidMigrationMap, i, j, err)
			}
			if oldPK == m.NewPrimaryKey {
				return fmt.Errorf("%w: mapping[%d] self-mapping %q", ErrInvalidMigrationMap, i, oldPK)
			}
			if seenOld[oldPK] {
				return fmt.Errorf("%w: duplicate old_primary_key %q across mappings", ErrInvalidMigrationMap, oldPK)
			}
			seenOld[oldPK] = true

			if j > 0 && cmp.Compare(m.OldPrimaryKeys[j-1], oldPK) >= 0 {
				return fmt.Errorf("%w: mapping[%d].old_primary_keys not strictly sorted at index %d", ErrInvalidMigrationMap, i, j)
			}
		}
	}

	if _, err := model.ParseDetailHash(mm.IntegrityHash); err != nil {
		return fmt.Errorf("%w: malformed integrity_hash: %v", ErrMigrationMapIntegrityMismatch, err)
	}
	expected, err := ComputeMigrationMapHash(mm.Mappings)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(mm.IntegrityHash), []byte(expected)) != 1 {
		return fmt.Errorf("%w: integrity_hash mismatch", ErrMigrationMapIntegrityMismatch)
	}
	return nil
}

// MarshalMigrationMap verifies mm and encodes it as deterministic 2-space indented JSON.
func MarshalMigrationMap(mm MigrationMapFile) ([]byte, error) {
	if err := mm.Verify(); err != nil {
		return nil, err
	}
	if mm.Mappings == nil {
		mm.Mappings = []MigrationMapping{}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(mm); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseAndVerifyMigrationMap decodes and strictly verifies a migration-map.json payload within maxBytes.
func ParseAndVerifyMigrationMap(raw []byte, maxBytes int64) (MigrationMapFile, error) {
	if maxBytes <= 0 {
		maxBytes = ingest.MaxYAMLBytes
	}
	bounded, err := ingest.ReadBounded(bytes.NewReader(raw), maxBytes)
	if err != nil {
		return MigrationMapFile{}, err
	}

	var mm MigrationMapFile
	dec := json.NewDecoder(bytes.NewReader(bounded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&mm); err != nil {
		return MigrationMapFile{}, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidMigrationMap, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return MigrationMapFile{}, fmt.Errorf("%w: unexpected trailing JSON content", ErrInvalidMigrationMap)
	}
	if mm.Mappings == nil {
		mm.Mappings = []MigrationMapping{}
	}
	if err := mm.Verify(); err != nil {
		return MigrationMapFile{}, err
	}
	return mm, nil
}

// ApplyTargetMigrationMap transforms mergeBaseBaseline entries in memory according to a verified
// target-branch migration map while strictly enforcing count conservation.
func ApplyTargetMigrationMap(mergeBaseBaseline BaselineFile, targetMigrationMap MigrationMapFile) (BaselineFile, error) {
	if err := mergeBaseBaseline.Verify(); err != nil {
		return BaselineFile{}, fmt.Errorf("merge-base baseline verification failed: %w", err)
	}
	if err := targetMigrationMap.Verify(); err != nil {
		return BaselineFile{}, fmt.Errorf("target migration map verification failed: %w", err)
	}

	oldToMapping := make(map[model.PrimaryKey]*MigrationMapping)
	for i := range targetMigrationMap.Mappings {
		m := &targetMigrationMap.Mappings[i]
		for _, oldPK := range m.OldPrimaryKeys {
			oldToMapping[oldPK] = m
		}
	}

	actualMappedCounts := make(map[model.PrimaryKey]int)
	grouped := make(map[findingGroupKey]*model.BaselineEntry, len(mergeBaseBaseline.Entries))

	for _, entry := range mergeBaseBaseline.Entries {
		targetEntry := entry
		if m, mapped := oldToMapping[entry.PrimaryKey]; mapped {
			actualMappedCounts[m.NewPrimaryKey] += entry.Count
			tool, ruleID, file, anchor, err := m.NewPrimaryKey.Parse()
			if err != nil {
				return BaselineFile{}, fmt.Errorf("%w: invalid new_primary_key %q: %v", ErrInvalidMigrationMap, m.NewPrimaryKey, err)
			}
			targetEntry.PrimaryKey = m.NewPrimaryKey
			targetEntry.Tool = tool
			targetEntry.RuleID = ruleID
			targetEntry.File = file
			targetEntry.Anchor = anchor
		}

		gk := findingGroupKey{pk: targetEntry.PrimaryKey, dh: targetEntry.DetailHash}
		if existing, ok := grouped[gk]; ok {
			existing.Count += targetEntry.Count
			if targetEntry.Severity.Rank() > existing.Severity.Rank() {
				existing.Severity = targetEntry.Severity
			}
			existing.FirstSeen = earlierTime(existing.FirstSeen, targetEntry.FirstSeen)
			existing.WeakAnchor = existing.WeakAnchor || targetEntry.WeakAnchor
		} else {
			copyEntry := targetEntry
			grouped[gk] = &copyEntry
		}
	}

	for _, m := range targetMigrationMap.Mappings {
		actual := actualMappedCounts[m.NewPrimaryKey]
		if actual != m.ConservedCount {
			return BaselineFile{}, fmt.Errorf(
				"%w: mapping to %q conserved_count=%d does not match merge-base actual count=%d",
				ErrMigrationCountMismatch,
				m.NewPrimaryKey,
				m.ConservedCount,
				actual,
			)
		}
	}

	outEntries := make([]model.BaselineEntry, 0, len(grouped))
	for _, e := range grouped {
		outEntries = append(outEntries, *e)
	}
	return BuildBaseline(mergeBaseBaseline.RatchetVersion, mergeBaseBaseline.ScannerVersions, outEntries)
}

// GenerateRebaseMap builds a verified MigrationMapFile for explicit old->new PrimaryKey renames.
func GenerateRebaseMap(
	ratchetVersion string,
	baseline BaselineFile,
	renames map[model.PrimaryKey]model.PrimaryKey,
	reason string,
) (MigrationMapFile, error) {
	if err := baseline.Verify(); err != nil {
		return MigrationMapFile{}, err
	}

	baseCounts := make(map[model.PrimaryKey]int)
	for _, e := range baseline.Entries {
		baseCounts[e.PrimaryKey] += e.Count
	}

	oldKeys := make([]model.PrimaryKey, 0, len(renames))
	for oldPK := range renames {
		oldKeys = append(oldKeys, oldPK)
	}
	slices.Sort(oldKeys)

	byNew := make(map[model.PrimaryKey]*MigrationMapping)
	for _, oldPK := range oldKeys {
		newPK := renames[oldPK]
		if _, _, _, _, err := oldPK.Parse(); err != nil {
			return MigrationMapFile{}, fmt.Errorf("%w: invalid old primary key %q: %v", ErrInvalidMigrationMap, oldPK, err)
		}
		if _, _, _, _, err := newPK.Parse(); err != nil {
			return MigrationMapFile{}, fmt.Errorf("%w: invalid new primary key %q: %v", ErrInvalidMigrationMap, newPK, err)
		}
		if oldPK == newPK {
			return MigrationMapFile{}, fmt.Errorf("%w: self-mapping %q", ErrInvalidMigrationMap, oldPK)
		}
		cnt := baseCounts[oldPK]
		if cnt == 0 {
			return MigrationMapFile{}, fmt.Errorf("%w: old primary key %q has 0 entries in baseline", ErrMigrationCountMismatch, oldPK)
		}

		if existing, ok := byNew[newPK]; ok {
			existing.OldPrimaryKeys = append(existing.OldPrimaryKeys, oldPK)
			existing.ConservedCount += cnt
		} else {
			byNew[newPK] = &MigrationMapping{
				OldPrimaryKeys: []model.PrimaryKey{oldPK},
				NewPrimaryKey:  newPK,
				ConservedCount: cnt,
				Reason:         reason,
			}
		}
	}

	mappings := make([]MigrationMapping, 0, len(byNew))
	for _, m := range byNew {
		mappings = append(mappings, *m)
	}
	return BuildMigrationMap(ratchetVersion, mappings)
}

type fileAnchorDetailKey struct {
	file   string
	anchor string
	dh     model.DetailHash
}

type fileDetailKey struct {
	file string
	dh   model.DetailHash
}

// GenerateMigrationMapFromSARIF pairs unmatched baseline entries against newFindings
// by (File, Anchor, DetailHash) or (File, DetailHash) to produce a many-to-1 MigrationMapFile
// and a MigrationReport listing any unmapped baseline entries.
func GenerateMigrationMapFromSARIF(
	ratchetVersion string,
	baseline BaselineFile,
	newFindings []model.Finding,
) (MigrationMapFile, MigrationReport, error) {
	if err := baseline.Verify(); err != nil {
		return MigrationMapFile{}, MigrationReport{}, err
	}

	newPKSet := make(map[model.PrimaryKey]bool, len(newFindings))
	byFAD := make(map[fileAnchorDetailKey][]model.PrimaryKey)
	byFD := make(map[fileDetailKey][]model.PrimaryKey)

	for i, f := range newFindings {
		if err := f.Validate(); err != nil {
			return MigrationMapFile{}, MigrationReport{}, fmt.Errorf("%w: finding[%d] invalid: %v", ErrInvalidMigrationMap, i, err)
		}
		newPKSet[f.PrimaryKey] = true
		fad := fileAnchorDetailKey{file: f.File, anchor: f.Anchor, dh: f.DetailHash}
		byFAD[fad] = append(byFAD[fad], f.PrimaryKey)
		fd := fileDetailKey{file: f.File, dh: f.DetailHash}
		byFD[fd] = append(byFD[fd], f.PrimaryKey)
	}

	for k := range byFAD {
		slices.Sort(byFAD[k])
	}
	for k := range byFD {
		slices.Sort(byFD[k])
	}

	report := MigrationReport{
		TotalBaselineCount: baseline.EntryCount,
	}

	oldToNew := make(map[model.PrimaryKey]model.PrimaryKey)
	oldCounts := make(map[model.PrimaryKey]int)
	var unmapped []model.BaselineEntry

	for _, entry := range baseline.Entries {
		if newPKSet[entry.PrimaryKey] {
			continue
		}

		var targetPK model.PrimaryKey
		if prevTarget, ok := oldToNew[entry.PrimaryKey]; ok {
			targetPK = prevTarget
		} else {
			fad := fileAnchorDetailKey{file: entry.File, anchor: entry.Anchor, dh: entry.DetailHash}
			for _, cand := range byFAD[fad] {
				if cand != entry.PrimaryKey {
					targetPK = cand
					break
				}
			}
			if targetPK == "" {
				fd := fileDetailKey{file: entry.File, dh: entry.DetailHash}
				for _, cand := range byFD[fd] {
					if cand != entry.PrimaryKey {
						targetPK = cand
						break
					}
				}
			}
		}

		if targetPK == "" {
			unmapped = append(unmapped, entry)
			continue
		}

		oldToNew[entry.PrimaryKey] = targetPK
		oldCounts[entry.PrimaryKey] += entry.Count
		report.MappedCount += entry.Count
	}

	byNew := make(map[model.PrimaryKey]*MigrationMapping)
	for oldPK, newPK := range oldToNew {
		cnt := oldCounts[oldPK]
		if existing, ok := byNew[newPK]; ok {
			existing.OldPrimaryKeys = append(existing.OldPrimaryKeys, oldPK)
			existing.ConservedCount += cnt
		} else {
			byNew[newPK] = &MigrationMapping{
				OldPrimaryKeys: []model.PrimaryKey{oldPK},
				NewPrimaryKey:  newPK,
				ConservedCount: cnt,
				Reason:         "scanner rule migration",
			}
		}
	}

	mappings := make([]MigrationMapping, 0, len(byNew))
	for _, m := range byNew {
		mappings = append(mappings, *m)
	}

	mm, err := BuildMigrationMap(ratchetVersion, mappings)
	if err != nil {
		return MigrationMapFile{}, MigrationReport{}, err
	}
	report.UnmappedEntries = unmapped
	return mm, report, nil
}

func canonicalizeMappings(mappings []MigrationMapping) ([]MigrationMapping, error) {
	sorted := make([]MigrationMapping, len(mappings))
	seenOld := make(map[model.PrimaryKey]bool)
	seenNew := make(map[model.PrimaryKey]bool)

	for i, m := range mappings {
		if len(m.OldPrimaryKeys) == 0 {
			return nil, fmt.Errorf("%w: mapping[%d] has empty old_primary_keys", ErrInvalidMigrationMap, i)
		}
		if m.ConservedCount < 1 {
			return nil, fmt.Errorf("%w: mapping[%d] conserved_count must be >= 1, got %d", ErrInvalidMigrationMap, i, m.ConservedCount)
		}
		if _, _, _, _, err := m.NewPrimaryKey.Parse(); err != nil {
			return nil, fmt.Errorf("%w: mapping[%d] invalid new_primary_key: %v", ErrInvalidMigrationMap, i, err)
		}
		if seenNew[m.NewPrimaryKey] {
			return nil, fmt.Errorf("%w: duplicate new_primary_key %q", ErrInvalidMigrationMap, m.NewPrimaryKey)
		}
		seenNew[m.NewPrimaryKey] = true

		oldCopy := make([]model.PrimaryKey, len(m.OldPrimaryKeys))
		for j, oldPK := range m.OldPrimaryKeys {
			if _, _, _, _, err := oldPK.Parse(); err != nil {
				return nil, fmt.Errorf("%w: mapping[%d].old_primary_keys[%d] invalid: %v", ErrInvalidMigrationMap, i, j, err)
			}
			if oldPK == m.NewPrimaryKey {
				return nil, fmt.Errorf("%w: mapping[%d] self-mapping %q", ErrInvalidMigrationMap, i, oldPK)
			}
			if seenOld[oldPK] {
				return nil, fmt.Errorf("%w: duplicate old_primary_key %q", ErrInvalidMigrationMap, oldPK)
			}
			seenOld[oldPK] = true
			oldCopy[j] = oldPK
		}
		slices.Sort(oldCopy)

		sorted[i] = MigrationMapping{
			OldPrimaryKeys: oldCopy,
			NewPrimaryKey:  m.NewPrimaryKey,
			ConservedCount: m.ConservedCount,
			Reason:         m.Reason,
		}
	}

	slices.SortFunc(sorted, func(a, b MigrationMapping) int {
		return cmp.Compare(a.NewPrimaryKey, b.NewPrimaryKey)
	})
	return sorted, nil
}

func earlierTime(a, b string) string {
	if b != "" && (a == "" || b < a) {
		return b
	}
	return a
}
