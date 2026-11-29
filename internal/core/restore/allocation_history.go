package restore

import (
	"bytes"
	"fmt"
	"strconv"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Full history links minted identities (including a create+delete in one
// changeset) to the permanent ID row and a retained allocator high-water mark.
type allocationHistory struct {
	providers   map[model.Revision][]string
	generations map[string]uint64
	marker      uint64
	names       map[string]driver.NameReservation
	counters    map[string]uint64
	minted      map[string]bool
	high        map[string]uint64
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
	decoded := make([]driver.DerivedRow, 0, len(rows))
	for _, row := range rows {
		decoded = append(decoded, driver.DerivedRow{Key: row.Key, Value: row.Value})
	}
	head, err := strconv.ParseUint(a.Manifest().NativeHead, 10, 64)
	if err != nil {
		return nil, err
	}
	canonical, out, err := checkedIdentityArchive(decoded, model.Natural64(head))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, data) {
		return nil, fmt.Errorf("noncanonical native identity archive")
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
	if (len(cs.Allocations) > 0 || cs.ProviderAllocation != nil) && (a == nil || revision <= a.marker) {
		return fmt.Errorf("allocation precedes identity migration")
	}
	if a == nil {
		return nil
	}
	if err := a.checkProvider(cs, revision); err != nil {
		return err
	}
	next := map[string]uint64{}
	for id, d := range cs.Allocations {
		if err := d.ValidateID(id); err != nil {
			return err
		}
		row := a.names[id]
		if a.minted[id] || row.ProviderSeal != "" || row.Kind != driver.NameID || row.From != cs.Revision {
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

func (a *allocationHistory) checkProvider(cs model.Changeset, revision uint64) error {
	ids := a.providers[cs.Revision]
	w := cs.ProviderAllocation
	if w == nil && len(ids) == 0 {
		return nil
	}
	if w == nil || revision <= a.marker || cs.Kind != model.ChangesetWrite || w.Validate() != nil {
		return fmt.Errorf("missing or invalid provider identity publication")
	}
	digest, err := model.ProviderIDsDigest(ids)
	if err != nil || w.Count != len(ids) || w.IDsDigest != digest {
		return fmt.Errorf("provider allocation differs from its permanent spelling set")
	}
	if a.generations == nil {
		a.generations = map[string]uint64{}
	}
	generation, _ := w.Generation.Uint64()
	if generation <= a.generations[w.Namespace] {
		return fmt.Errorf("nonadvancing provider checkpoint generation")
	}
	a.generations[w.Namespace] = generation
	seal := w.Seal()
	for _, id := range ids {
		row := a.names[id]
		if row.ProviderSeal != seal || row.From != cs.Revision || row.Kind != driver.NameID || a.minted[id] {
			return fmt.Errorf("provider checkpoint differs from its permanent spelling reservation")
		}
		a.minted[id] = true
	}
	return nil
}
