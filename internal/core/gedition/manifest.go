package gedition

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// SectionDescriptor indexes one bounded immutable Format-G materialized switch
// section chunk.
type SectionDescriptor struct {
	SectionKind   string `json:"sectionKind"`
	CodecVersion  uint32 `json:"codecVersion"`
	SHA256        string `json:"sha256"`
	EncodedLength int    `json:"encodedLength"`
	RowCount      int    `json:"rowCount"`
	FirstKey      string `json:"firstKey"`
	LastKey       string `json:"lastKey"`
}

// SectionID returns the deterministic identifier of a section descriptor from
// (SectionKind, CodecVersion, SHA256, EncodedLength).
func (d SectionDescriptor) SectionID() string {
	return fmt.Sprintf("%s/v%d/%s/%d", d.SectionKind, d.CodecVersion, d.SHA256, d.EncodedLength)
}

// Validate checks bounds and field formats on a single SectionDescriptor.
func (d SectionDescriptor) Validate() error {
	if d.SectionKind == "" {
		return fmt.Errorf("gedition section: sectionKind is required")
	}
	if d.CodecVersion == 0 {
		return fmt.Errorf("gedition section: codecVersion must be positive")
	}
	if !isLowerHex64(d.SHA256) {
		return fmt.Errorf("gedition section: sha256 must be 64-char lowercase hex")
	}
	if d.EncodedLength <= 0 || d.EncodedLength > SectionMaxBytes {
		return fmt.Errorf("gedition section: encodedLength %d exceeds valid range [1, %d]", d.EncodedLength, SectionMaxBytes)
	}
	if d.RowCount < 0 || d.RowCount > SectionMaxRows {
		return fmt.Errorf("gedition section: rowCount %d exceeds valid range [0, %d]", d.RowCount, SectionMaxRows)
	}
	if d.RowCount > 0 {
		if d.FirstKey == "" || d.LastKey == "" {
			return fmt.Errorf("gedition section: nonempty section requires firstKey and lastKey")
		}
		if d.FirstKey > d.LastKey {
			return fmt.Errorf("gedition section: firstKey exceeds lastKey")
		}
	} else if d.FirstKey != "" || d.LastKey != "" {
		return fmt.Errorf("gedition section: empty section must have empty key bounds")
	}
	return nil
}

// PrivateEventDescriptor is one versioned event emitted for a materialized
// Format-G change entry, distinct from legacy changeset event arrays.
type PrivateEventDescriptor struct {
	DescriptorOrdinal uint32          `json:"descriptorOrdinal"`
	Family            string          `json:"family"`
	Version           uint32          `json:"version"`
	EventType         string          `json:"eventType"`
	Payload           json.RawMessage `json:"payload,omitempty"`
}

// Validate checks a PrivateEventDescriptor.
func (e PrivateEventDescriptor) Validate() error {
	if e.Family == "" {
		return fmt.Errorf("gedition event: family is required")
	}
	if e.Version == 0 {
		return fmt.Errorf("gedition event: version must be positive")
	}
	if e.EventType == "" {
		return fmt.Errorf("gedition event: eventType is required")
	}
	if len(e.Payload) != 0 && !json.Valid(e.Payload) {
		return fmt.Errorf("gedition event: payload must be valid JSON")
	}
	return nil
}

// ChangeEntry is one materialized row entry in a Format-G switch section,
// keyed by (OriginStore, OriginIncarnation, OriginRevision, RefArm, Kind, Key,
// Branch) and ordered strictly by CanonicalKey and zero-based Ordinal.
type ChangeEntry struct {
	Ordinal           uint64                   `json:"ordinal"`
	OriginStore       string                   `json:"originStore"`
	OriginIncarnation string                   `json:"originIncarnation"`
	OriginRevision    model.Revision           `json:"originRevision"`
	RefArm            string                   `json:"refArm"`
	Kind              string                   `json:"kind"`
	Key               string                   `json:"key"`
	Branch            model.Branch             `json:"branch"`
	PrevVersionRev    model.Revision           `json:"prevVersionRev,omitempty"`
	FinalVersionRev   model.Revision           `json:"finalVersionRev,omitempty"`
	Tombstone         bool                     `json:"tombstone,omitempty"`
	BeforeSHA256      string                   `json:"beforeSha256,omitempty"`
	AfterSHA256       string                   `json:"afterSha256,omitempty"`
	Unchanged         bool                     `json:"unchanged,omitempty"`
	TouchedPaths      []string                 `json:"touchedPaths,omitempty"`
	EffectType        string                   `json:"effectType"`
	Events            []PrivateEventDescriptor `json:"events,omitempty"`
}

// CanonicalKey returns the length-framed canonical ordering key of e:
// (OriginStore, OriginIncarnation, OriginRevision, RefArm, Kind, Key, Branch).
func (e ChangeEntry) CanonicalKey() string {
	branch := e.Branch.String()
	if branch == "" {
		branch = "0"
	}
	return frameStrings(
		e.OriginStore,
		e.OriginIncarnation,
		e.OriginRevision.String(),
		e.RefArm,
		e.Kind,
		e.Key,
		branch,
	)
}

// Validate checks a single materialized ChangeEntry.
func (e ChangeEntry) Validate() error {
	if e.OriginStore == "" || e.OriginIncarnation == "" {
		return fmt.Errorf("gedition change: originStore and originIncarnation are required")
	}
	if e.OriginRevision == "" {
		return fmt.Errorf("gedition change: originRevision is required")
	}
	if err := e.OriginRevision.Validate(); err != nil {
		return fmt.Errorf("gedition change: invalid originRevision: %w", err)
	}
	switch e.RefArm {
	case "id", "key", "external", "provider":
	default:
		return fmt.Errorf("gedition change: invalid refArm %q", e.RefArm)
	}
	if e.Kind == "" || e.Key == "" {
		return fmt.Errorf("gedition change: kind and key are required")
	}
	if err := e.Branch.Validate(); err != nil {
		return fmt.Errorf("gedition change: invalid branch: %w", err)
	}
	if e.PrevVersionRev != "" {
		if err := e.PrevVersionRev.Validate(); err != nil {
			return fmt.Errorf("gedition change: invalid prevVersionRev: %w", err)
		}
	}
	if e.FinalVersionRev != "" {
		if err := e.FinalVersionRev.Validate(); err != nil {
			return fmt.Errorf("gedition change: invalid finalVersionRev: %w", err)
		}
	}
	if e.BeforeSHA256 != "" && !isLowerHex64(e.BeforeSHA256) {
		return fmt.Errorf("gedition change: invalid beforeSha256")
	}
	if e.AfterSHA256 != "" && !isLowerHex64(e.AfterSHA256) {
		return fmt.Errorf("gedition change: invalid afterSha256")
	}
	if e.Tombstone && e.AfterSHA256 != "" {
		return fmt.Errorf("gedition change: tombstone entry must not carry afterSha256")
	}
	if e.Unchanged {
		if len(e.Events) != 0 {
			return fmt.Errorf("gedition change: unchanged entry must not emit events")
		}
		if e.BeforeSHA256 != "" && e.AfterSHA256 != "" && e.BeforeSHA256 != e.AfterSHA256 {
			return fmt.Errorf("gedition change: unchanged entry has mismatched before/after hashes")
		}
	}
	if e.EffectType == "" {
		return fmt.Errorf("gedition change: effectType is required")
	}
	for i, ev := range e.Events {
		if ev.DescriptorOrdinal != uint32(i) {
			return fmt.Errorf("gedition change: event %d has non-contiguous descriptorOrdinal %d", i, ev.DescriptorOrdinal)
		}
		if err := ev.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// SectionChunk is the decoded payload of one bounded materialized section.
type SectionChunk struct {
	SectionKind  string          `json:"sectionKind"`
	CodecVersion uint32          `json:"codecVersion"`
	Entries      []ChangeEntry   `json:"entries"`
	RawPayload   json.RawMessage `json:"rawPayload,omitempty"`
}

// BuildSectionChunk validates entries, enforces SectionMaxRows and
// SectionMaxBytes, encodes the canonical chunk bytes, and returns its paired
// SectionDescriptor and canonical encoded bytes.
func BuildSectionChunk(sectionKind string, codecVersion uint32, entries []ChangeEntry) (SectionDescriptor, []byte, error) {
	if sectionKind == "" {
		return SectionDescriptor{}, nil, fmt.Errorf("gedition section: sectionKind is required")
	}
	if codecVersion == 0 {
		return SectionDescriptor{}, nil, fmt.Errorf("gedition section: codecVersion must be positive")
	}
	if len(entries) > SectionMaxRows {
		return SectionDescriptor{}, nil, fmt.Errorf("gedition section: row count %d exceeds cap %d", len(entries), SectionMaxRows)
	}
	clean := make([]ChangeEntry, len(entries))
	var prevKey string
	for i, entry := range entries {
		if err := entry.Validate(); err != nil {
			return SectionDescriptor{}, nil, fmt.Errorf("gedition section: entry %d: %w", i, err)
		}
		key := entry.CanonicalKey()
		if i > 0 {
			if key <= prevKey {
				return SectionDescriptor{}, nil, fmt.Errorf("gedition section: entry %d key out of canonical order", i)
			}
			if entry.Ordinal != entries[i-1].Ordinal+1 {
				return SectionDescriptor{}, nil, fmt.Errorf("gedition section: entry %d ordinal %d is not contiguous after %d", i, entry.Ordinal, entries[i-1].Ordinal)
			}
		}
		prevKey = key
		clean[i] = entry
	}
	chunk := SectionChunk{
		SectionKind:  sectionKind,
		CodecVersion: codecVersion,
		Entries:      clean,
	}
	raw, err := json.Marshal(chunk)
	if err != nil {
		return SectionDescriptor{}, nil, fmt.Errorf("gedition section: marshal chunk: %w", err)
	}
	if len(raw) > SectionMaxBytes {
		return SectionDescriptor{}, nil, fmt.Errorf("gedition section: encoded length %d exceeds cap %d", len(raw), SectionMaxBytes)
	}
	desc := SectionDescriptor{
		SectionKind:   sectionKind,
		CodecVersion:  codecVersion,
		SHA256:        sha256Hex(raw),
		EncodedLength: len(raw),
		RowCount:      len(clean),
	}
	if len(clean) > 0 {
		desc.FirstKey = clean[0].CanonicalKey()
		desc.LastKey = clean[len(clean)-1].CanonicalKey()
	}
	return desc, raw, nil
}

// DecodeSectionChunk strictly decodes and validates one SectionChunk payload.
func DecodeSectionChunk(raw []byte) (*SectionChunk, error) {
	if len(raw) > SectionMaxBytes {
		return nil, fmt.Errorf("gedition section: encoded length %d exceeds cap %d", len(raw), SectionMaxBytes)
	}
	var chunk SectionChunk
	if err := decodeStrictJSON(raw, &chunk); err != nil {
		return nil, err
	}
	if chunk.SectionKind == "" || chunk.CodecVersion == 0 {
		return nil, fmt.Errorf("gedition section: sectionKind and positive codecVersion are required")
	}
	if len(chunk.Entries) > SectionMaxRows {
		return nil, fmt.Errorf("gedition section: row count %d exceeds cap %d", len(chunk.Entries), SectionMaxRows)
	}
	if len(chunk.RawPayload) != 0 && !json.Valid(chunk.RawPayload) {
		return nil, fmt.Errorf("gedition section: invalid rawPayload JSON")
	}
	for i, entry := range chunk.Entries {
		if err := entry.Validate(); err != nil {
			return nil, fmt.Errorf("gedition section: entry %d: %w", i, err)
		}
	}
	return &chunk, nil
}

// SwitchManifest binds the complete sorted index of bounded sections, roots,
// and totals for a Format-G switch generation.
type SwitchManifest struct {
	SwitchID                string              `json:"switchId"`
	OriginStoreID           string              `json:"originStoreId"`
	OriginIncarnation       string              `json:"originIncarnation"`
	OriginRevision          model.Revision      `json:"originRevision"`
	SourcePhysicalGen       uint64              `json:"sourcePhysicalGen"`
	TargetPhysicalGen       uint64              `json:"targetPhysicalGen"`
	PredecessorMarkerDigest string              `json:"predecessorMarkerDigest,omitempty"`
	EnvelopeDigest          string              `json:"envelopeDigest"`
	CompilationDigest       string              `json:"compilationDigest"`
	TotalRows               uint64              `json:"totalRows"`
	TotalEvents             uint64              `json:"totalEvents"`
	TotalEncodedBytes       uint64              `json:"totalEncodedBytes"`
	Sections                []SectionDescriptor `json:"sections"`
	AllocatorRootDigest     string              `json:"allocatorRootDigest,omitempty"`
	CheckpointRootDigest    string              `json:"checkpointRootDigest,omitempty"`
}

// Validate verifies structural invariants of the manifest header and section
// descriptors (without inspecting section chunk bytes).
func (m SwitchManifest) Validate() error {
	if m.SwitchID == "" {
		return fmt.Errorf("gedition manifest: switchId is required")
	}
	if m.OriginStoreID == "" || m.OriginIncarnation == "" {
		return fmt.Errorf("gedition manifest: originStoreId and originIncarnation are required")
	}
	if m.OriginRevision == "" {
		return fmt.Errorf("gedition manifest: originRevision is required")
	}
	if err := m.OriginRevision.Validate(); err != nil {
		return fmt.Errorf("gedition manifest: invalid originRevision: %w", err)
	}
	if m.TargetPhysicalGen == 0 || m.TargetPhysicalGen <= m.SourcePhysicalGen {
		return fmt.Errorf("gedition manifest: targetPhysicalGen (%d) must exceed sourcePhysicalGen (%d)", m.TargetPhysicalGen, m.SourcePhysicalGen)
	}
	if m.PredecessorMarkerDigest != "" && !isLowerHex64(m.PredecessorMarkerDigest) {
		return fmt.Errorf("gedition manifest: invalid predecessorMarkerDigest")
	}
	if !isLowerHex64(m.EnvelopeDigest) || !isLowerHex64(m.CompilationDigest) {
		return fmt.Errorf("gedition manifest: envelopeDigest and compilationDigest must be 64-char lowercase hex")
	}
	if m.AllocatorRootDigest != "" && !isLowerHex64(m.AllocatorRootDigest) {
		return fmt.Errorf("gedition manifest: invalid allocatorRootDigest")
	}
	if m.CheckpointRootDigest != "" && !isLowerHex64(m.CheckpointRootDigest) {
		return fmt.Errorf("gedition manifest: invalid checkpointRootDigest")
	}
	if m.Sections == nil {
		return fmt.Errorf("gedition manifest: sections array must be non-nil")
	}
	var sumRows, sumBytes uint64
	lastKeyByKind := map[string]string{}
	seenKinds := map[string]bool{}
	var prevKind string
	for i, desc := range m.Sections {
		if err := desc.Validate(); err != nil {
			return fmt.Errorf("gedition manifest: section %d: %w", i, err)
		}
		if i > 0 && desc.SectionKind != prevKind {
			if desc.SectionKind < prevKind || seenKinds[desc.SectionKind] {
				return fmt.Errorf("gedition manifest: section %d kind %q is out of sorted order", i, desc.SectionKind)
			}
		}
		seenKinds[desc.SectionKind] = true
		prevKind = desc.SectionKind
		if desc.RowCount > 0 {
			if prev, ok := lastKeyByKind[desc.SectionKind]; ok && desc.FirstKey <= prev {
				return fmt.Errorf("gedition manifest: section %d overlaps or reorders keys for kind %q", i, desc.SectionKind)
			}
			lastKeyByKind[desc.SectionKind] = desc.LastKey
		}
		sumRows += uint64(desc.RowCount)
		sumBytes += uint64(desc.EncodedLength)
	}
	if sumRows != m.TotalRows {
		return fmt.Errorf("gedition manifest: totalRows %d does not match section sum %d", m.TotalRows, sumRows)
	}
	if sumBytes != m.TotalEncodedBytes {
		return fmt.Errorf("gedition manifest: totalEncodedBytes %d does not match section sum %d", m.TotalEncodedBytes, sumBytes)
	}
	return nil
}

// CanonicalJSON validates and canonically encodes m.
func (m SwitchManifest) CanonicalJSON() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// Digest returns the lowercase hex SHA-256 of m's canonical JSON representation.
func (m SwitchManifest) Digest() (string, error) {
	raw, err := m.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// EncodeSwitchManifest validates and canonically encodes m.
func EncodeSwitchManifest(m SwitchManifest) ([]byte, error) { return m.CanonicalJSON() }

// DecodeSwitchManifest strictly decodes and validates a SwitchManifest.
func DecodeSwitchManifest(raw []byte) (*SwitchManifest, error) {
	var m SwitchManifest
	if err := decodeStrictJSON(raw, &m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// VerifyManifestAndSections performs complete end-to-end cryptographic and
// structural verification of manifest against its section chunks, rejecting
// missing, extra, corrupt, reordered, overlapping, duplicate-ordinal, gapped,
// or over-cap sections.
func VerifyManifestAndSections(manifest SwitchManifest, chunks [][]byte) error {
	if err := manifest.Validate(); err != nil {
		return err
	}
	if len(chunks) != len(manifest.Sections) {
		return fmt.Errorf("gedition verify: got %d section chunks, manifest declares %d", len(chunks), len(manifest.Sections))
	}
	var totalRows, totalEvents, totalBytes uint64
	seenOrdinalsByKind := map[string]map[uint64]bool{}
	nextOrdinalByKind := map[string]uint64{}
	lastKeyByKind := map[string]string{}

	for i, desc := range manifest.Sections {
		raw := chunks[i]
		if len(raw) == 0 {
			return fmt.Errorf("gedition verify: section %d payload is empty", i)
		}
		if len(raw) > SectionMaxBytes {
			return fmt.Errorf("gedition verify: section %d encoded length %d exceeds cap %d", i, len(raw), SectionMaxBytes)
		}
		if len(raw) != desc.EncodedLength {
			return fmt.Errorf("gedition verify: section %d length %d != descriptor %d", i, len(raw), desc.EncodedLength)
		}
		if got := sha256Hex(raw); got != desc.SHA256 {
			return fmt.Errorf("gedition verify: section %d sha256 mismatch (got %s, want %s)", i, got, desc.SHA256)
		}
		chunk, err := DecodeSectionChunk(raw)
		if err != nil {
			return fmt.Errorf("gedition verify: section %d: %w", i, err)
		}
		if chunk.SectionKind != desc.SectionKind || chunk.CodecVersion != desc.CodecVersion {
			return fmt.Errorf("gedition verify: section %d kind/version mismatch", i)
		}
		if len(chunk.Entries) != desc.RowCount {
			return fmt.Errorf("gedition verify: section %d row count %d != descriptor %d", i, len(chunk.Entries), desc.RowCount)
		}
		seenOrd := seenOrdinalsByKind[desc.SectionKind]
		if seenOrd == nil {
			seenOrd = map[uint64]bool{}
			seenOrdinalsByKind[desc.SectionKind] = seenOrd
		}
		for j, entry := range chunk.Entries {
			key := entry.CanonicalKey()
			if prev, hasPrev := lastKeyByKind[desc.SectionKind]; hasPrev && key <= prev {
				return fmt.Errorf("gedition verify: section %d entry %d key overlaps or reorders prior key", i, j)
			}
			lastKeyByKind[desc.SectionKind] = key
			if seenOrd[entry.Ordinal] {
				return fmt.Errorf("gedition verify: section %d entry %d duplicate ordinal %d", i, j, entry.Ordinal)
			}
			wantOrd := nextOrdinalByKind[desc.SectionKind]
			if entry.Ordinal != wantOrd {
				return fmt.Errorf("gedition verify: section %d entry %d ordinal %d != expected %d", i, j, entry.Ordinal, wantOrd)
			}
			seenOrd[entry.Ordinal] = true
			nextOrdinalByKind[desc.SectionKind] = wantOrd + 1
			totalEvents += uint64(len(entry.Events))
		}
		if len(chunk.Entries) > 0 {
			if first := chunk.Entries[0].CanonicalKey(); first != desc.FirstKey {
				return fmt.Errorf("gedition verify: section %d firstKey mismatch", i)
			}
			if last := chunk.Entries[len(chunk.Entries)-1].CanonicalKey(); last != desc.LastKey {
				return fmt.Errorf("gedition verify: section %d lastKey mismatch", i)
			}
		}
		// Reject non-canonical chunk bytes so section digests bind exact canonical encoding.
		canonicalChunk, err := json.Marshal(chunk)
		if err != nil || !bytes.Equal(raw, canonicalChunk) {
			return fmt.Errorf("gedition verify: section %d bytes are not canonical", i)
		}
		totalRows += uint64(len(chunk.Entries))
		totalBytes += uint64(len(raw))
	}
	if totalRows != manifest.TotalRows {
		return fmt.Errorf("gedition verify: verified rows %d != manifest %d", totalRows, manifest.TotalRows)
	}
	if totalEvents != manifest.TotalEvents {
		return fmt.Errorf("gedition verify: verified events %d != manifest %d", totalEvents, manifest.TotalEvents)
	}
	if totalBytes != manifest.TotalEncodedBytes {
		return fmt.Errorf("gedition verify: verified bytes %d != manifest %d", totalBytes, manifest.TotalEncodedBytes)
	}
	return nil
}
