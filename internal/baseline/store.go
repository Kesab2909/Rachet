package baseline

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/buildinfo"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

// CurrentSchemaVersion is the only baseline.json schema version accepted by Ratchet.
const CurrentSchemaVersion = "2"

var (
	ErrUnknownBaselineSchema     = errors.New("unknown baseline schema version")
	ErrBaselineIntegrityMismatch = errors.New("baseline integrity check failed")
	ErrInvalidBaseline           = errors.New("invalid baseline structure")
)

// ExitCodeForError maps baseline store errors to deterministic Ratchet exit codes.
func ExitCodeForError(err error) model.ExitCode {
	if err == nil {
		return model.ExitPass
	}
	return model.ExitIntegrityFail
}

// BaselineFile represents the canonical Schema v2 baseline.json document.
type BaselineFile struct {
	SchemaVersion   string                `json:"schema_version"`
	RatchetVersion  string                `json:"ratchet_version"`
	ScannerVersions map[string]string     `json:"scanner_versions"`
	EntryCount      int                   `json:"entry_count"`
	IntegrityHash   string                `json:"integrity_hash"`
	Entries         []model.BaselineEntry `json:"entries"`
}

// ComputeIntegrityHash computes the canonical SHA-256 hex digest over sorted baseline entries.
//
// Note: integrity_hash is an integrity check against accidental corruption or unreviewed
// baseline edits; the primary security control is reading target-branch baselines from
// origin/<target> combined with subset monotonicity and CODEOWNERS enforcement.
func ComputeIntegrityHash(entries []model.BaselineEntry) (string, error) {
	sorted := make([]model.BaselineEntry, len(entries))
	for i, e := range entries {
		if err := e.Validate(); err != nil {
			return "", fmt.Errorf("%w: entry[%d]: %v", ErrInvalidBaseline, i, err)
		}
		sorted[i] = e
	}
	slices.SortFunc(sorted, model.CompareBaselineEntries)

	for i := 1; i < len(sorted); i++ {
		if model.CompareBaselineEntries(sorted[i-1], sorted[i]) == 0 {
			return "", fmt.Errorf("%w: duplicate entry (%s, %s)", ErrInvalidBaseline, sorted[i].PrimaryKey, sorted[i].DetailHash)
		}
	}

	canonical, err := model.CanonicalJSON(sorted)
	if err != nil {
		return "", fmt.Errorf("%w: canonical JSON encoding failed: %v", ErrInvalidBaseline, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// BuildBaseline constructs a verified Schema v2 BaselineFile from entries.
func BuildBaseline(ratchetVersion string, scannerVersions map[string]string, entries []model.BaselineEntry) (BaselineFile, error) {
	sorted := make([]model.BaselineEntry, len(entries))
	for i, e := range entries {
		if err := e.Validate(); err != nil {
			return BaselineFile{}, fmt.Errorf("%w: entry[%d]: %v", ErrInvalidBaseline, i, err)
		}
		sorted[i] = e
	}
	slices.SortFunc(sorted, model.CompareBaselineEntries)

	integrityHash, err := ComputeIntegrityHash(sorted)
	if err != nil {
		return BaselineFile{}, err
	}

	ver := strings.TrimSpace(ratchetVersion)
	if ver == "" {
		ver = buildinfo.Current().Version
	}

	scanners := make(map[string]string, len(scannerVersions))
	for k, v := range scannerVersions {
		scanners[k] = v
	}

	return BaselineFile{
		SchemaVersion:   CurrentSchemaVersion,
		RatchetVersion:  ver,
		ScannerVersions: scanners,
		EntryCount:      len(sorted),
		IntegrityHash:   integrityHash,
		Entries:         sorted,
	}, nil
}

// Verify enforces schema version, entry count, canonical sort order, uniqueness,
// and constant-time integrity_hash verification on a BaselineFile.
func (bf BaselineFile) Verify() error {
	if bf.SchemaVersion != CurrentSchemaVersion {
		return fmt.Errorf("%w: got %q, want %q", ErrUnknownBaselineSchema, bf.SchemaVersion, CurrentSchemaVersion)
	}
	if bf.EntryCount != len(bf.Entries) {
		return fmt.Errorf("%w: entry_count=%d does not match len(entries)=%d", ErrBaselineIntegrityMismatch, bf.EntryCount, len(bf.Entries))
	}

	for i, e := range bf.Entries {
		if err := e.Validate(); err != nil {
			return fmt.Errorf("%w: entry[%d]: %v", ErrInvalidBaseline, i, err)
		}
		if i > 0 {
			order := model.CompareBaselineEntries(bf.Entries[i-1], e)
			if order > 0 {
				return fmt.Errorf("%w: entries are not in canonical sorted order at index %d", ErrInvalidBaseline, i)
			}
			if order == 0 {
				return fmt.Errorf("%w: duplicate entry (%s, %s) at index %d", ErrInvalidBaseline, e.PrimaryKey, e.DetailHash, i)
			}
		}
	}

	if _, err := model.ParseDetailHash(bf.IntegrityHash); err != nil {
		return fmt.Errorf("%w: malformed integrity_hash: %v", ErrBaselineIntegrityMismatch, err)
	}

	expected, err := ComputeIntegrityHash(bf.Entries)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(bf.IntegrityHash), []byte(expected)) != 1 {
		return fmt.Errorf("%w: integrity_hash mismatch", ErrBaselineIntegrityMismatch)
	}
	return nil
}

// MarshalBaseline re-verifies bf and encodes it as deterministic 2-space indented JSON.
func MarshalBaseline(bf BaselineFile) ([]byte, error) {
	if err := bf.Verify(); err != nil {
		return nil, err
	}
	if bf.Entries == nil {
		bf.Entries = []model.BaselineEntry{}
	}
	if bf.ScannerVersions == nil {
		bf.ScannerVersions = map[string]string{}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseAndVerifyBaseline decodes and strictly verifies a baseline.json payload within maxBytes.
func ParseAndVerifyBaseline(raw []byte, maxBytes int64) (BaselineFile, error) {
	if maxBytes <= 0 {
		maxBytes = ingest.HardMaxSARIFBytes
	}
	bounded, err := ingest.ReadBounded(bytes.NewReader(raw), maxBytes)
	if err != nil {
		return BaselineFile{}, err
	}

	var bf BaselineFile
	dec := json.NewDecoder(bytes.NewReader(bounded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bf); err != nil {
		return BaselineFile{}, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidBaseline, err)
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return BaselineFile{}, fmt.Errorf("%w: unexpected trailing JSON content", ErrInvalidBaseline)
	}

	if bf.Entries == nil {
		bf.Entries = []model.BaselineEntry{}
	}
	if bf.ScannerVersions == nil {
		bf.ScannerVersions = map[string]string{}
	}

	if err := bf.Verify(); err != nil {
		return BaselineFile{}, err
	}
	return bf, nil
}

// ReadBaselineFile reads a baseline.json file within maxBytes and verifies its schema and integrity.
func ReadBaselineFile(path string, maxBytes int64) (BaselineFile, error) {
	if maxBytes <= 0 {
		maxBytes = ingest.HardMaxSARIFBytes
	}
	data, err := ingest.ReadBoundedFile(path, maxBytes)
	if err != nil {
		return BaselineFile{}, err
	}
	return ParseAndVerifyBaseline(data, maxBytes)
}

type findingGroupKey struct {
	pk model.PrimaryKey
	dh model.DetailHash
}

// EntriesFromFindings converts validated findings into canonical, grouped BaselineEntry records.
func EntriesFromFindings(findings []model.Finding, firstSeenUTC string) ([]model.BaselineEntry, error) {
	if firstSeenUTC == "" {
		return nil, fmt.Errorf("%w: firstSeenUTC must not be empty", ErrInvalidBaseline)
	}
	if _, err := time.Parse(time.RFC3339, firstSeenUTC); err != nil {
		return nil, fmt.Errorf("%w: firstSeenUTC %q is not valid RFC3339: %v", ErrInvalidBaseline, firstSeenUTC, err)
	}

	grouped := make(map[findingGroupKey]*model.BaselineEntry, len(findings))
	for i, f := range findings {
		if err := f.Validate(); err != nil {
			return nil, fmt.Errorf("%w: finding[%d]: %v", ErrInvalidBaseline, i, err)
		}

		k := findingGroupKey{pk: f.PrimaryKey, dh: f.DetailHash}
		if existing, ok := grouped[k]; ok {
			existing.Count++
			if f.Severity.Rank() > existing.Severity.Rank() {
				existing.Severity = f.Severity
			}
			existing.WeakAnchor = existing.WeakAnchor || f.WeakAnchor
			continue
		}

		grouped[k] = &model.BaselineEntry{
			PrimaryKey: f.PrimaryKey,
			Tool:       f.Tool,
			RuleID:     f.RuleID,
			File:       f.File,
			Anchor:     f.Anchor,
			DetailHash: f.DetailHash,
			Count:      1,
			Severity:   f.Severity,
			FirstSeen:  firstSeenUTC,
			WeakAnchor: f.WeakAnchor,
		}
	}

	out := make([]model.BaselineEntry, 0, len(grouped))
	for _, entry := range grouped {
		out = append(out, *entry)
	}
	slices.SortFunc(out, model.CompareBaselineEntries)
	return out, nil
}
