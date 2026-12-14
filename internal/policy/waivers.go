package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

const (
	// DefaultWaiversPath is the canonical target-branch path for Ratchet waivers.
	DefaultWaiversPath = ".github/ratchet/waivers.yml"
	// WaiversSchemaVersion is the supported schema version for waivers.yml.
	WaiversSchemaVersion = 1
	// DefaultMaxWaiverLifetimeDays is the default maximum allowed waiver lifetime (90 days).
	DefaultMaxWaiverLifetimeDays = 90
	// ExpiringSoonWindowDays is the threshold within which active waivers are flagged as expiring soon.
	ExpiringSoonWindowDays = 14
)

var (
	ErrInvalidWaiver          = errors.New("invalid waiver configuration")
	ErrWaiverLifetimeExceeded = errors.New("waiver exceeds maximum allowed lifetime")
)

// WaiverExitCodeForError maps waiver parsing/validation errors to model.ExitIntegrityFail (2).
func WaiverExitCodeForError(err error) model.ExitCode {
	if err == nil {
		return model.ExitPass
	}
	return model.ExitIntegrityFail
}

// Waiver defines a time-bounded, ticket-backed exception for a specific PrimaryKey (and optional DetailHash).
type Waiver struct {
	PrimaryKey model.PrimaryKey `yaml:"primary_key" json:"primary_key"`
	DetailHash model.DetailHash `yaml:"detail_hash,omitempty" json:"detail_hash,omitempty"`
	Count      int              `yaml:"count" json:"count"`
	Owner      string           `yaml:"owner" json:"owner"`
	Ticket     string           `yaml:"ticket" json:"ticket"`
	Reason     string           `yaml:"reason" json:"reason"`
	IssuedOn   string           `yaml:"issued_on,omitempty" json:"issued_on,omitempty"`
	ExpiresOn  string           `yaml:"expires_on" json:"expires_on"`
}

// WaiversFile represents the parsed and validated .github/ratchet/waivers.yml document.
type WaiversFile struct {
	Version int      `yaml:"version" json:"version"`
	Waivers []Waiver `yaml:"waivers" json:"waivers"`
}

// WaiverStatus captures the evaluation state of a single Waiver at a given UTC timestamp.
type WaiverStatus struct {
	Waiver        Waiver
	Active        bool
	Expired       bool
	ExpiringSoon  bool
	DaysRemaining int
	ConsumedCount int
}

// WaiverEvaluation contains the updated MatchRecords and waiver accounting summaries.
type WaiverEvaluation struct {
	Records        []model.MatchRecord
	Statuses       []WaiverStatus
	ActiveCount    int
	ExpiringSoon   []WaiverStatus
	Expired        []WaiverStatus
	WaivedFindings int
	ExpiredHits    int
}

type rawWaiversFile struct {
	Version *int        `yaml:"version"`
	Waivers []rawWaiver `yaml:"waivers"`
}

type rawWaiver struct {
	PrimaryKey string `yaml:"primary_key"`
	DetailHash string `yaml:"detail_hash"`
	Count      *int   `yaml:"count"`
	Owner      string `yaml:"owner"`
	Ticket     string `yaml:"ticket"`
	Reason     string `yaml:"reason"`
	IssuedOn   string `yaml:"issued_on"`
	ExpiresOn  string `yaml:"expires_on"`
}

// ReadWaiversFile reads and validates a waivers.yml file within MaxYAMLBytes.
func ReadWaiversFile(filePath string, nowUTC time.Time) (WaiversFile, error) {
	data, err := ingest.ReadBoundedFile(filePath, ingest.MaxYAMLBytes)
	if err != nil {
		return WaiversFile{}, err
	}
	return ParseWaivers(data, nowUTC)
}

// ParseWaivers parses and validates waivers.yml using DefaultMaxWaiverLifetimeDays (90 days).
func ParseWaivers(raw []byte, nowUTC time.Time) (WaiversFile, error) {
	return ParseWaiversWithMaxLifetime(raw, nowUTC, DefaultMaxWaiverLifetimeDays)
}

// ParseWaiversWithMaxLifetime strictly decodes and validates waivers.yml against maxLifetimeDays.
func ParseWaiversWithMaxLifetime(raw []byte, nowUTC time.Time, maxLifetimeDays int) (WaiversFile, error) {
	if maxLifetimeDays <= 0 {
		return WaiversFile{}, fmt.Errorf("%w: maxLifetimeDays must be > 0", ErrInvalidWaiver)
	}

	bounded, err := ingest.ReadBounded(bytes.NewReader(raw), ingest.MaxYAMLBytes)
	if err != nil {
		return WaiversFile{}, err
	}
	if len(bytes.TrimSpace(bounded)) == 0 {
		return WaiversFile{}, fmt.Errorf("%w: empty waivers document", ErrInvalidWaiver)
	}

	var rw rawWaiversFile
	dec := yaml.NewDecoder(bytes.NewReader(bounded))
	dec.KnownFields(true)
	if err := dec.Decode(&rw); err != nil {
		return WaiversFile{}, fmt.Errorf("%w: YAML decode failed: %v", ErrInvalidWaiver, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return WaiversFile{}, fmt.Errorf("%w: unexpected trailing YAML document", ErrInvalidWaiver)
	}

	version := WaiversSchemaVersion
	if rw.Version != nil {
		if *rw.Version != 0 && *rw.Version != WaiversSchemaVersion {
			return WaiversFile{}, fmt.Errorf("%w: unsupported version %d (expected %d)", ErrInvalidWaiver, *rw.Version, WaiversSchemaVersion)
		}
		if *rw.Version == WaiversSchemaVersion {
			version = *rw.Version
		}
	}

	todayDate := truncateUTCDate(nowUTC)
	maxDur := time.Duration(maxLifetimeDays) * 24 * time.Hour

	waivers := make([]Waiver, 0, len(rw.Waivers))
	for i, item := range rw.Waivers {
		pk := model.PrimaryKey(strings.TrimSpace(item.PrimaryKey))
		if _, _, _, _, err := pk.Parse(); err != nil {
			return WaiversFile{}, fmt.Errorf("%w: waivers[%d].primary_key: %v", ErrInvalidWaiver, i, err)
		}

		var dh model.DetailHash
		if trimmedDH := strings.TrimSpace(item.DetailHash); trimmedDH != "" {
			parsedDH, err := model.ParseDetailHash(trimmedDH)
			if err != nil {
				return WaiversFile{}, fmt.Errorf("%w: waivers[%d].detail_hash: %v", ErrInvalidWaiver, i, err)
			}
			dh = parsedDH
		}

		count := 1
		if item.Count != nil {
			if *item.Count <= 0 || *item.Count > 10000 {
				return WaiversFile{}, fmt.Errorf("%w: waivers[%d].count must be in [1, 10000], got %d", ErrInvalidWaiver, i, *item.Count)
			}
			count = *item.Count
		}

		owner := strings.TrimSpace(ingest.SanitizeString(item.Owner, ingest.MaxStringLen))
		if owner == "" {
			return WaiversFile{}, fmt.Errorf("%w: waivers[%d].owner must not be empty", ErrInvalidWaiver, i)
		}
		ticket := strings.TrimSpace(ingest.SanitizeString(item.Ticket, ingest.MaxStringLen))
		if ticket == "" {
			return WaiversFile{}, fmt.Errorf("%w: waivers[%d].ticket must not be empty", ErrInvalidWaiver, i)
		}
		reason := strings.TrimSpace(ingest.SanitizeString(item.Reason, ingest.MaxStringLen))
		if reason == "" {
			return WaiversFile{}, fmt.Errorf("%w: waivers[%d].reason must not be empty", ErrInvalidWaiver, i)
		}

		if err := validateUTCDate(item.ExpiresOn); err != nil {
			return WaiversFile{}, fmt.Errorf("%w: waivers[%d].expires_on: %v", ErrInvalidWaiver, i, err)
		}
		expiresDate, _ := time.Parse("2006-01-02", item.ExpiresOn)

		if item.IssuedOn != "" {
			if err := validateUTCDate(item.IssuedOn); err != nil {
				return WaiversFile{}, fmt.Errorf("%w: waivers[%d].issued_on: %v", ErrInvalidWaiver, i, err)
			}
			issuedDate, _ := time.Parse("2006-01-02", item.IssuedOn)
			if issuedDate.After(expiresDate) {
				return WaiversFile{}, fmt.Errorf("%w: waivers[%d].issued_on (%s) > expires_on (%s)", ErrInvalidWaiver, i, item.IssuedOn, item.ExpiresOn)
			}
			if expiresDate.Sub(issuedDate) > maxDur {
				return WaiversFile{}, fmt.Errorf("%w: waivers[%d] lifetime exceeds %d days", ErrWaiverLifetimeExceeded, i, maxLifetimeDays)
			}
		} else if !nowUTC.IsZero() {
			if expiresDate.Sub(todayDate) > maxDur {
				return WaiversFile{}, fmt.Errorf("%w: waivers[%d] expires_on (%s) exceeds %d days from today", ErrWaiverLifetimeExceeded, i, item.ExpiresOn, maxLifetimeDays)
			}
		}

		waivers = append(waivers, Waiver{
			PrimaryKey: pk,
			DetailHash: dh,
			Count:      count,
			Owner:      owner,
			Ticket:     ticket,
			Reason:     reason,
			IssuedOn:   item.IssuedOn,
			ExpiresOn:  item.ExpiresOn,
		})
	}

	return WaiversFile{
		Version: version,
		Waivers: waivers,
	}, nil
}

// CanonicalHash computes the deterministic 64-char lowercase SHA-256 hex digest of wf.
func (wf WaiversFile) CanonicalHash() (string, error) {
	raw, err := model.CanonicalJSON(wf)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type waiverSlot struct {
	waiver        Waiver
	active        bool
	expired       bool
	expiringSoon  bool
	daysRemaining int
	remaining     int
	consumed      int
}

// ApplyWaivers partitions wf into active and expired waivers at nowUTC, applies active waivers
// with count-capacity capping (detail_hash-specific before wildcard), and promotes findings
// matching expired waivers (C ∩ W_expired) back to ClassNew.
func ApplyWaivers(records []model.MatchRecord, wf WaiversFile, nowUTC time.Time) (WaiverEvaluation, error) {
	todayDate := truncateUTCDate(nowUTC)

	allSlots := make([]*waiverSlot, 0, len(wf.Waivers))
	activeSlots := make([]*waiverSlot, 0, len(wf.Waivers))
	expiredSlots := make([]*waiverSlot, 0)

	for i, w := range wf.Waivers {
		if err := validateUTCDate(w.ExpiresOn); err != nil {
			return WaiverEvaluation{}, fmt.Errorf("%w: waivers[%d].expires_on: %v", ErrInvalidWaiver, i, err)
		}
		expiresDate, _ := time.Parse("2006-01-02", w.ExpiresOn)
		daysRemaining := int(expiresDate.Sub(todayDate) / (24 * time.Hour))

		if expiresDate.Before(todayDate) {
			slot := &waiverSlot{
				waiver:        w,
				active:        false,
				expired:       true,
				daysRemaining: daysRemaining,
			}
			allSlots = append(allSlots, slot)
			expiredSlots = append(expiredSlots, slot)
			continue
		}

		slot := &waiverSlot{
			waiver:        w,
			active:        true,
			expired:       false,
			expiringSoon:  daysRemaining <= ExpiringSoonWindowDays,
			daysRemaining: daysRemaining,
			remaining:     w.Count,
		}
		allSlots = append(allSlots, slot)
		activeSlots = append(activeSlots, slot)
	}

	slices.SortFunc(activeSlots, compareWaiverSlots)

	sortedRecords := make([]model.MatchRecord, len(records))
	copy(sortedRecords, records)
	slices.SortFunc(sortedRecords, func(a, b model.MatchRecord) int {
		return model.CompareFindings(a.Finding, b.Finding)
	})

	waivedFindings := 0
	expiredHits := 0

	for i := range sortedRecords {
		rec := &sortedRecords[i]

		matchedActive := false
		for _, slot := range activeSlots {
			if slot.remaining <= 0 {
				continue
			}
			if waiverMatchesFinding(slot.waiver, rec.Finding) {
				slot.remaining--
				slot.consumed++
				waivedFindings++
				rec.Classification = model.ClassWaived
				rec.Blocking = false
				rec.WaiverTicket = slot.waiver.Ticket
				matchedActive = true
				break
			}
		}
		if matchedActive {
			continue
		}

		for _, slot := range expiredSlots {
			if waiverMatchesFinding(slot.waiver, rec.Finding) {
				expiredHits++
				if rec.Classification == model.ClassLegacy || rec.Classification == model.ClassLegacyModified {
					rec.Classification = model.ClassNew
				}
				break
			}
		}
	}

	slices.SortFunc(allSlots, compareWaiverSlots)

	statuses := make([]WaiverStatus, 0, len(allSlots))
	var expiringSoon []WaiverStatus
	var expired []WaiverStatus

	for _, slot := range allSlots {
		st := WaiverStatus{
			Waiver:        slot.waiver,
			Active:        slot.active,
			Expired:       slot.expired,
			ExpiringSoon:  slot.expiringSoon,
			DaysRemaining: slot.daysRemaining,
			ConsumedCount: slot.consumed,
		}
		statuses = append(statuses, st)
		if st.ExpiringSoon {
			expiringSoon = append(expiringSoon, st)
		}
		if st.Expired {
			expired = append(expired, st)
		}
	}

	return WaiverEvaluation{
		Records:        sortedRecords,
		Statuses:       statuses,
		ActiveCount:    len(activeSlots),
		ExpiringSoon:   expiringSoon,
		Expired:        expired,
		WaivedFindings: waivedFindings,
		ExpiredHits:    expiredHits,
	}, nil
}

func waiverMatchesFinding(w Waiver, f model.Finding) bool {
	if w.PrimaryKey != f.PrimaryKey {
		return false
	}
	return w.DetailHash == "" || w.DetailHash == f.DetailHash
}

func compareWaiverSlots(a, b *waiverSlot) int {
	// Exact DetailHash waivers come before wildcard (DetailHash == "") waivers.
	aExact := a.waiver.DetailHash != ""
	bExact := b.waiver.DetailHash != ""
	if aExact != bExact {
		if aExact {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.waiver.PrimaryKey, b.waiver.PrimaryKey); c != 0 {
		return c
	}
	if c := cmp.Compare(a.waiver.DetailHash, b.waiver.DetailHash); c != 0 {
		return c
	}
	if c := cmp.Compare(a.waiver.ExpiresOn, b.waiver.ExpiresOn); c != 0 {
		return c
	}
	return cmp.Compare(a.waiver.Ticket, b.waiver.Ticket)
}

func truncateUTCDate(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}
