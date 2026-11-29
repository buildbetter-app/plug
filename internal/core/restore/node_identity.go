package restore

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const identityMember = "allocator/node-identities.json"

type archiveIdentityRow struct {
	Key   string `json:"key"`
	Value []byte `json:"value"`
}

// appendNodeIdentity copies the permanent spelling and prefix counters at the
// same pinned head as records. The tar digest binds their exact logical bytes.
func appendNodeIdentity(ctx context.Context, store driver.Store, r driver.Reader, epoch *scopemigration.Commitment, records []nativeRecord, members map[string][]byte, full bool, versions []driver.Version, changes []model.Changeset) error {
	if epoch == nil {
		for _, rec := range records {
			if rec.Ref.ID == scopemigration.MarkerID {
				return fmt.Errorf("enumerated a migration marker absent at the pinned head")
			}
		}
		for _, cs := range changes {
			if len(cs.Allocations) > 0 || cs.ProviderAllocation != nil {
				return fmt.Errorf("allocation precedes identity migration")
			}
		}
		return nil
	}
	at := model.Natural64(epoch.Revision)
	v := r.Snapshot()
	origin, err := store.Read(ctx, driver.View{Incarnation: v.Incarnation, At: &at})
	if err != nil {
		return err
	}
	defer origin.Close()
	sealRows, err := origin.Get(ctx, []model.Ref{{ID: scopemigration.MarkerID}})
	if err != nil {
		return err
	}
	if len(sealRows) != 1 {
		return fmt.Errorf("missing migration publication")
	}
	current, err := r.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
	if err != nil {
		return err
	}
	data, audit, err := checkedIdentityArchive(current, *v.At)
	if err != nil {
		return err
	}
	audit.marker = epoch.Revision
	published, err := origin.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
	if err != nil {
		return err
	}
	_, seed, err := checkedIdentityArchive(published, at)
	if err != nil {
		return err
	}
	if err := audit.checkSeed(seed); err != nil {
		return err
	}
	if err := audit.checkCurrent(ctx, r, records, sealRows[0]); err != nil {
		return err
	}
	if err := audit.checkSlugHistory(ctx, origin, seed, versions, changes, *v.At); err != nil {
		return err
	}
	// Head-only exports also verify the retained publication and receipts before
	// discarding the changeset stream. This matters even after every item closes.
	if full || len(audit.providers) > 0 || slices.ContainsFunc(changes, func(cs model.Changeset) bool {
		return cs.ProviderAllocation != nil || len(cs.Allocations) > 0
	}) {
		// The exported log must contain the same independently verified R
		// receipt even when nothing has been written since cutover.
		receipts, err := origin.Changesets(ctx, &driver.Cursor{Incarnation: v.Incarnation, Revision: model.Natural64(epoch.Revision - 1)}, 1)
		if err != nil {
			return err
		}
		if len(receipts) != 1 || receipts[0].Revision != at {
			return fmt.Errorf("missing migration changeset at publication")
		}
		if err := audit.checkDumpLog(ctx, r, changes, receipts[0]); err != nil {
			return err
		}
	}
	members[identityMember] = data
	return nil
}

// A later incarnation cannot reinterpret or release any spelling admitted at R.
func (a *allocationHistory) checkSeed(seed *allocationHistory) error {
	for name, before := range seed.names {
		after, ok := a.names[name]
		if !ok || after.Kind != before.Kind || after.ID != before.ID || after.From != before.From || after.ProviderSeal != before.ProviderSeal || before.Retired != "" && after.Retired != before.Retired {
			return fmt.Errorf("node identity diverges from its cutover reservation")
		}
		if before.Retired == "" && after.Retired != "" {
			end, _ := after.Retired.Uint64()
			if end <= a.marker {
				return fmt.Errorf("slug retired before its sealed cutover state")
			}
		}
	}
	for name, claim := range a.names {
		from, _ := claim.From.Uint64()
		if from <= a.marker && seed.names[name].Kind == driver.NameFree {
			return fmt.Errorf("unsealed historical spelling")
		}
	}
	for prefix, count := range seed.counters {
		if a.counters[prefix] < count {
			return fmt.Errorf("allocation counter precedes cutover")
		}
		a.high["root/"+prefix] = count
	}
	return nil
}

func (a *allocationHistory) checkCurrent(ctx context.Context, r driver.Reader, records []nativeRecord, marker driver.Record) error {
	lookup, ok := r.(driver.NameRegistryReader)
	if !ok {
		return driver.ErrUnsupported
	}
	foundMarker := false
	liveSlugs := map[string]bool{}
	liveNodes := map[string]nativeRecord{}
	for _, row := range records {
		if row.Ref.ID == marker.Ref.ID && row.Ref.Branch.IsZero() {
			if foundMarker || row.Kind != marker.Kind || row.Revision != marker.Revision || !bytes.Equal(row.Body, marker.Body) {
				return fmt.Errorf("enumerated marker differs from the verified cutover")
			}
			foundMarker = true
		}
		if !row.Ref.IsID() || !row.Ref.Branch.IsZero() {
			continue
		}
		id := row.Ref.ID
		claim := a.names[id]
		if claim.Kind == driver.NameSlug {
			return fmt.Errorf("stored ID collides with reserved slug")
		}
		if row.Kind != "bead" {
			continue
		}
		if _, duplicate := liveNodes[id]; duplicate {
			return fmt.Errorf("duplicate current node %q in dump", id)
		}
		liveNodes[id] = row
		doc, err := pipeline.DecodeDocument(row.Body)
		if err != nil || doc.ID != id || doc.Name == "" || doc.CheckNodeRevision(row.Revision) != nil {
			return fmt.Errorf("invalid migrated node %q in dump", id)
		}
		slug := ""
		if doc.Slug != nil {
			slug = *doc.Slug
		}
		if claim.Kind != driver.NameID || claim.ID != id || claim.CurrentSlug != slug {
			return fmt.Errorf("node %q differs from archived identity", id)
		}
		for _, name := range []string{id, slug} {
			if name == "" {
				continue
			}
			point, err := lookup.NameReservation(ctx, name)
			if err != nil {
				return err
			}
			// Native is the independent physical-ID observation. It is not
			// serialized into the permanent spelling row.
			if point.Native != (name == id) {
				return fmt.Errorf("node %q differs from physical identity catalog", id)
			}
			point.Native = false
			if point != a.names[name] {
				return fmt.Errorf("node %q differs between registry point read and backup inventory", id)
			}
		}
		if slug != "" {
			liveSlugs[slug] = true
		}
	}
	if !foundMarker {
		return fmt.Errorf("verified cutover missing from dump records")
	}
	for spelling, c := range a.names {
		if c.ProviderSeal != "" {
			point, err := lookup.NameReservation(ctx, spelling)
			if err != nil {
				return err
			}
			if point != c {
				return fmt.Errorf("provider spelling differs from its physical catalog")
			}
		}
		if c.Kind == driver.NameSlug && c.Retired == "" && !liveSlugs[spelling] {
			return fmt.Errorf("live slug has no corresponding node")
		}
	}
	// IDs without a slug can represent live nodes, provider identities, or
	// deleted nodes. Detect a missing enumerated node using the physical
	// snapshot rather than inferring liveness from its permanent reservation.
	ids := make([]model.Ref, 0, len(a.names))
	for _, name := range slices.Sorted(maps.Keys(a.names)) {
		if a.names[name].Kind == driver.NameID {
			ids = append(ids, model.RefByID(name, "0"))
		}
	}
	for batch := range slices.Chunk(ids, 512) {
		actual, err := r.Get(ctx, batch)
		if err != nil {
			return err
		}
		for _, physical := range actual {
			if physical.Kind != "bead" {
				continue
			}
			expected, ok := liveNodes[physical.Ref.ID]
			if !ok || physical.Revision != expected.Revision || !bytes.Equal(expected.Body, physical.Body) {
				return fmt.Errorf("node enumeration differs from pinned physical record %q", physical.Ref.ID)
			}
			delete(liveNodes, physical.Ref.ID)
		}
	}
	if len(liveNodes) != 0 {
		return fmt.Errorf("dump includes a node absent from its pinned snapshot")
	}
	return nil
}

func (a *allocationHistory) checkDumpLog(ctx context.Context, r driver.Reader, log []model.Changeset, cutover model.Changeset) error {
	byRevision := map[model.Revision]model.Changeset{}
	last := uint64(0)
	seenCutover := false
	snapshot := r.Snapshot()
	for _, cs := range log {
		n, err := cs.Revision.Uint64()
		if err != nil || n == 0 || (n <= last || last >= a.marker && n != last+1) || cs.Incarnation != snapshot.Incarnation || !cs.Branch.IsZero() {
			return fmt.Errorf("incomplete native identity changeset sequence")
		}
		last = n
		if n == a.marker {
			// Compare complete durable envelopes, including the receipt chain
			// and every migrated record. A short/altered enumeration must fail.
			left, err := json.Marshal(cs)
			if err != nil {
				return err
			}
			right, err := json.Marshal(cutover)
			if err != nil {
				return err
			}
			if !bytes.Equal(left, right) {
				return fmt.Errorf("exported cutover differs from the verified migration receipt")
			}
			seenCutover = true
		}
		if err := a.check(cs, n); err != nil {
			return err
		}
		if len(cs.Allocations) > 0 || cs.ProviderAllocation != nil {
			byRevision[cs.Revision] = cs
		}
	}
	if !seenCutover || model.Natural64(last) != *snapshot.At {
		return fmt.Errorf("cutover or tail missing from full native identity history")
	}
	if err := a.complete(); err != nil {
		return err
	}
	for prefix, count := range a.counters {
		if a.high["root/"+prefix] != count {
			return fmt.Errorf("unexplained allocator counter in native identity history")
		}
	}
	check, ok := r.(driver.NativeAllocationReceiptReader)
	if !ok {
		return driver.ErrUnsupported
	}
	return check.VisitRetainedAllocationReceipts(ctx, model.Natural64(a.marker), func(digest string, receipt driver.IdempotencyRecord) error {
		cs, allocates := byRevision[receipt.Commit.Revision]
		if !allocates || cs.AllocationReceiptDigest == "" || digest != cs.AllocationReceiptDigest {
			// A no-op under another G4 scope can share the issuing revision.
			// Only the issuer could have published a changeset at that revision.
			if receipt.Changeset.ProviderAllocation != nil || len(receipt.Changeset.Allocations) != 0 || allocates && receipt.Changeset.Kind != "" {
				return fmt.Errorf("retained allocation receipt has the wrong issuing identity")
			}
			return model.ValidateAllocationReceipt(nil, receipt.Commit.Results)
		}
		if receipt.Changeset.Kind == "" {
			return fmt.Errorf("retained allocation receipt is missing its issuing changeset")
		}
		stored, err := json.Marshal(receipt.Changeset)
		if err != nil {
			return err
		}
		logged, err := json.Marshal(cs)
		if err != nil {
			return err
		}
		if !bytes.Equal(stored, logged) {
			return fmt.Errorf("retained allocation receipt differs from its issuing changeset")
		}
		return model.ValidateAllocationReceipt(cs.Allocations, receipt.Commit.Results)
	})
}

func encodeIdentityArchive(rows []driver.DerivedRow, head model.Revision) ([]byte, error) {
	data, _, err := checkedIdentityArchive(rows, head)
	return data, err
}

func checkedIdentityArchive(rows []driver.DerivedRow, head model.Revision) ([]byte, *allocationHistory, error) {
	entries := make([]archiveIdentityRow, 0, len(rows))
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
		entries = append(entries, archiveIdentityRow{row.Key, row.Value})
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
	return data, &allocationHistory{providers: providers, names: names, counters: counters, minted: map[string]bool{}, high: map[string]uint64{}}, err
}

// Native head restore creates revision one of a new incarnation. It cannot
// preserve the cutover's revision-bound seal, slug intervals or receipts.
func checkIdentityRestore(a *dumpformat.Archive, rows []driver.Record) error {
	if _, ok := a.NativeMember(identityMember); ok {
		return fmt.Errorf("head restore cannot preserve the node identity registry and migration history")
	}
	for _, row := range rows {
		if row.Ref.ID == scopemigration.MarkerID {
			return fmt.Errorf("head restore cannot preserve the projects-as-nodes migration seal")
		}
		if row.Kind == "bead" {
			var identity struct{ Name, Slug json.RawMessage }
			if err := json.Unmarshal(row.Body, &identity); err != nil {
				return err
			}
			if identity.Name != nil || identity.Slug != nil {
				return fmt.Errorf("head restore cannot admit a node identity without migration history")
			}
		}
	}
	return nil
}
