package restore

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Full history links minted identities (including a create+delete in one
// changeset) to the permanent ID row and a retained allocator high-water mark.
type allocationHistory struct {
	marker   uint64
	names    map[string]driver.NameReservation
	counters map[string]uint64
	minted   map[string]bool
	high     map[string]uint64
}

func readAllocationHistory(a *dumpformat.Archive) (*allocationHistory, error) {
	data, ok := a.NativeMember(identityMember)
	if !ok {
		return nil, nil
	}
	var rows []archiveIdentityRow
	if err := decodeNativeLine(data, &rows); err != nil {
		return nil, err
	}
	out := &allocationHistory{names: map[string]driver.NameReservation{}, counters: map[string]uint64{}, minted: map[string]bool{}, high: map[string]uint64{}}
	var decoded []driver.DerivedRow
	for _, row := range rows {
		d := driver.DerivedRow{Key: row.Key, Value: row.Value}
		decoded = append(decoded, d)
		if strings.HasPrefix(d.Key, driver.NameRegistryPrefix) {
			spelling, name, err := driver.DecodeNameReservation(d)
			if err != nil {
				return nil, err
			}
			out.names[spelling] = name
		} else if prefix, ok := strings.CutPrefix(d.Key, "identity/v1/counter/"); ok && len(d.Value) == 8 {
			out.counters[prefix] = binary.BigEndian.Uint64(d.Value)
		}
	}
	head, err := strconv.ParseUint(a.Manifest().NativeHead, 10, 64)
	if err != nil {
		return nil, err
	}
	if _, err := encodeIdentityArchive(decoded, model.Natural64(head)); err != nil {
		return nil, err
	}
	records, ok := a.NativeMember("records/native.ndjson")
	if !ok {
		return nil, fmt.Errorf("missing native records for identity archive")
	}
	for _, line := range nativeLines(records) {
		var row nativeRecord
		if err := decodeNativeLine(line, &row); err != nil {
			return nil, err
		}
		if row.Ref.ID != scopemigration.MarkerID {
			continue
		}
		var seal scopemigration.Commitment
		if err := decodeNativeLine(row.Body, &seal); err != nil {
			return nil, err
		}
		if row.Kind != "migration" || seal.Class != scopemigration.Class || seal.Revision == 0 || seal.Revision > head || row.Revision != model.Natural64(seal.Revision) || out.marker != 0 {
			return nil, fmt.Errorf("invalid migration revision for identity history")
		}
		out.marker = seal.Revision
	}
	if out.marker == 0 {
		return nil, fmt.Errorf("missing migration receipt for identity archive")
	}
	return out, nil
}

func (a *allocationHistory) check(cs model.Changeset, revision uint64) error {
	if len(cs.Allocations) > 0 && (a == nil || revision <= a.marker) {
		return fmt.Errorf("allocation precedes identity migration")
	}
	if a == nil {
		return nil
	}
	next := map[string]uint64{}
	for id, d := range cs.Allocations {
		if err := d.ValidateID(id); err != nil {
			return err
		}
		row := a.names[id]
		if a.minted[id] || row.Kind != driver.NameID || row.From != cs.Revision {
			return fmt.Errorf("allocation differs from permanent name reservation")
		}
		a.minted[id] = true
		n, err := strconv.ParseUint(d.Counter, 10, 64)
		if err != nil {
			return err
		}
		key := "parent/" + d.Parent
		if d.Parent == "" {
			key = "root/" + d.Prefix
			if n > a.counters[d.Prefix] {
				return fmt.Errorf("allocation exceeds archived counter")
			}
		}
		if n <= a.high[key] {
			return fmt.Errorf("allocation reused a counter")
		}
		next[key] = max(next[key], n)
	}
	for key, n := range next {
		a.high[key] = n
	}
	return nil
}

func (a *allocationHistory) complete() error {
	if a == nil {
		return nil
	}
	for id, name := range a.names {
		n, err := name.From.Uint64()
		if err != nil {
			return err
		}
		if name.Kind == driver.NameID && n > a.marker && !a.minted[id] {
			return fmt.Errorf("node identity missing its recorded allocation")
		}
	}
	return nil
}
