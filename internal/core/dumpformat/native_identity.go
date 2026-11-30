package dumpformat

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const NativeIdentityMember = "allocator/node-identities.json"
const NativeMarkedHistoryMember = "history/cutover.json"

type nativeIdentityRow struct {
	Key   string `json:"key"`
	Value []byte `json:"value"`
}

// NativeIdentityInventory contains the decoded registry and allocation counters
// at the native dump's pinned revision.
type NativeIdentityInventory struct {
	Names     map[string]driver.NameReservation
	Counters  map[string]uint64
	Providers map[model.Revision][]string
}

// EncodeNativeIdentityMember validates a sorted snapshot and emits its canonical bytes.
func EncodeNativeIdentityMember(rows []driver.DerivedRow, head model.Revision) ([]byte, *NativeIdentityInventory, error) {
	entries := make([]nativeIdentityRow, 0, len(rows))
	counters := map[string]uint64{}
	names := map[string]driver.NameReservation{}
	providers := map[model.Revision][]string{}
	for _, row := range rows {
		if len(entries) > 0 && entries[len(entries)-1].Key >= row.Key || row.Index != nil {
			return nil, nil, fmt.Errorf("invalid node identity archive ordering or index")
		}
		switch {
		case strings.HasPrefix(row.Key, driver.NameRegistryPrefix):
			name, claim, err := driver.DecodeNameReservation(row)
			if err != nil {
				return nil, nil, err
			}
			for _, rev := range []model.Revision{claim.From, claim.Retired} {
				if cmp, err := rev.Compare(head); err != nil || cmp > 0 {
					return nil, nil, fmt.Errorf("node identity revision exceeds dump head")
				}
			}
			names[name] = claim
			if claim.ProviderSeal != "" {
				providers[claim.From] = append(providers[claim.From], name)
			}
		case strings.HasPrefix(row.Key, "identity/v1/counter/"):
			prefix := strings.TrimPrefix(row.Key, "identity/v1/counter/")
			if prefix != "" && !model.ValidNodePrefix(prefix) || len(row.Value) != 8 || binary.BigEndian.Uint64(row.Value) == 0 {
				return nil, nil, fmt.Errorf("invalid node allocation counter")
			}
			counters[prefix] = binary.BigEndian.Uint64(row.Value)
		default:
			return nil, nil, fmt.Errorf("unknown identity row %q", row.Key)
		}
		entries = append(entries, nativeIdentityRow{row.Key, row.Value})
	}
	for name, claim := range names {
		switch claim.Kind {
		case driver.NameSlug:
			owner := names[claim.ID]
			if owner.Kind != driver.NameID || (owner.CurrentSlug == name) != claim.Retired.IsZero() {
				return nil, nil, fmt.Errorf("slug reservation differs from its owner")
			}
		case driver.NameID:
			if claim.CurrentSlug != "" {
				slug := names[claim.CurrentSlug]
				if slug.Kind != driver.NameSlug || slug.ID != claim.ID || !slug.Retired.IsZero() {
					return nil, nil, fmt.Errorf("node reservation differs from its current slug")
				}
			}
		}
	}
	data, err := json.Marshal(entries)
	return data, &NativeIdentityInventory{Providers: providers, Names: names, Counters: counters}, err
}

// DecodeNativeIdentityMember checks that the dump contains the exact canonical
// registry encoding and all ID, slug and counter references are valid at head.
func DecodeNativeIdentityMember(raw []byte, head model.Revision) (*NativeIdentityInventory, error) {
	_, inventory, err := DecodeNativeIdentityRows(raw, head)
	return inventory, err
}

// DecodeNativeIdentityRows returns the exact derived rows represented by the
// authenticated identity member together with its decoded inventory. Restore
// callers use the rows to republish the permanent spelling registry in the
// new incarnation without reconstructing or normalizing any key.
func DecodeNativeIdentityRows(raw []byte, head model.Revision) ([]driver.DerivedRow, *NativeIdentityInventory, error) {
	var rows []nativeIdentityRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, nil, fmt.Errorf("invalid native identity archive: %w", err)
	}
	derived := make([]driver.DerivedRow, len(rows))
	for i, row := range rows {
		derived[i] = driver.DerivedRow{Key: row.Key, Value: row.Value}
	}
	encoded, inventory, err := EncodeNativeIdentityMember(derived, head)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(encoded, raw) {
		return nil, nil, fmt.Errorf("noncanonical native identity archive")
	}
	return derived, inventory, nil
}

// Only these two revision-bound record identities extend the marked archive's
// kind registry. Offline source and ordinary native archives keep their own kinds.
type nativeMigrationRecords struct {
	head, seal, mapping          uint64
	claimedDigest, mappingDigest string
}

func (m *nativeMigrationRecords) record(line []byte) error {
	var row struct {
		Ref      model.Ref       `json:"ref"`
		Revision uint64          `json:"revision"`
		Body     json.RawMessage `json:"body"`
	}
	var kind string
	fields := map[string]any{"kind": &kind, "ref": &row.Ref, "revision": &row.Revision, "body": &row.Body}
	if err := model.DecodeLinkMembers(line, fields); err != nil || len(fields) != 0 || kind != "migration" || !row.Ref.IsID() || !row.Ref.Branch.IsZero() || row.Revision == 0 || row.Revision > m.head || len(row.Body) == 0 || row.Body[0] != '{' {
		return fmt.Errorf("invalid native migration record")
	}
	switch row.Ref.ID {
	case model.ScopeMigrationMarkerID:
		var seal struct {
			Class         string `json:"class"`
			Revision      uint64 `json:"revision"`
			MappingDigest string `json:"mappingDigest"`
		}
		if err := json.Unmarshal(row.Body, &seal); err != nil || m.seal != 0 || seal.Class != model.ScopeMigrationClass || seal.Revision != row.Revision {
			return fmt.Errorf("invalid or repeated native migration seal")
		}
		m.seal, m.claimedDigest = row.Revision, seal.MappingDigest
	case model.ScopeMigrationMappingID:
		if m.mapping != 0 {
			return fmt.Errorf("repeated native migration mapping")
		}
		m.mapping, m.mappingDigest = row.Revision, digest(row.Body)
	default:
		return fmt.Errorf("unknown native migration record %q", row.Ref.ID)
	}
	return nil
}
