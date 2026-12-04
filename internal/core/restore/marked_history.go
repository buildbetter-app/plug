package restore

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// A marked head archive retains a base at R-1 and the exact log and versions
// after it. Full archives retain the entire log. Both carry the publication's
// sealed registry, independently of the current allocator inventory.
type markedHistoryMember struct {
	Floor      model.Revision     `json:"floor"`
	Seed       json.RawMessage    `json:"cutoverRegistry"`
	Kinds      map[string]string  `json:"recordKinds"`
	Checkpoint *driver.Checkpoint `json:"workflowCheckpoint,omitempty"`
}

func dumpMarkedHistory(ctx context.Context, store driver.Store, meta driver.Meta, mode string, cutover uint64, records []nativeRecord, versions []driver.Version, changes []model.Changeset) ([]driver.Version, []model.Changeset, []byte, error) {
	revision := model.Natural64(cutover)
	origin, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &revision})
	if err != nil {
		return nil, nil, nil, err
	}
	defer origin.Close()
	seed, err := origin.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
	if err != nil {
		return nil, nil, nil, err
	}
	raw, _, err := dumpformat.EncodeNativeIdentityMember(seed, revision)
	if err != nil {
		return nil, nil, nil, err
	}
	member := markedHistoryMember{Floor: model.Natural64(0), Seed: raw, Kinds: map[string]string{}}
	if sources, ok := store.(driver.SourcePlaneSnapshotStore); ok {
		pinned, err := sources.ReadSourcePlaneSnapshot(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head}, []string{driver.SourcePlaneWorkflowNamespaceV1})
		if err != nil {
			return nil, nil, nil, err
		}
		checkpoint, err := pinned.SourcePlaneCheckpoint(driver.SourcePlaneWorkflowNamespaceV1)
		if errors.Is(err, driver.ErrUnsupported) {
			err = nil // The requested namespace is absent.
		}
		if err := errors.Join(err, pinned.Close()); err != nil {
			return nil, nil, nil, fmt.Errorf("cannot read pinned workflow state: %w", err)
		}
		if checkpoint.Generation != 0 || len(checkpoint.Payload) != 0 {
			if _, err := workflow.ValidateOrdinaryRestoreCheckpoint(ctx, checkpoint, nil); err != nil {
				return nil, nil, nil, err
			}
			member.Checkpoint = &checkpoint
		}
	}
	kinds := make(map[string]string, len(records))
	for _, row := range records {
		kinds[nativeRecordKey(row)] = row.Kind
	}
	floor := uint64(0)
	if mode == "head" {
		floor = cutover - 1
		member.Floor = model.Natural64(floor)
		changes = slices.DeleteFunc(changes, func(cs model.Changeset) bool {
			at, _ := cs.Revision.Uint64()
			return at <= floor
		})
	}
	latestLive := map[string]driver.Version{}
	baseline := map[string]driver.Version{}
	var kept []driver.Version
	for _, version := range versions {
		key := nativeRecordKey(nativeRecord{Ref: version.Ref})
		at, _ := version.Revision.Uint64()
		if !version.Deleted {
			latestLive[key] = version
		}
		if at <= floor {
			baseline[key] = version
		} else {
			kept = append(kept, version)
			member.Kinds[key] = kinds[key]
		}
	}
	for key, version := range baseline {
		if version.Deleted {
			if _, needed := member.Kinds[key]; !needed {
				continue
			}
		}
		body, err := nativeVersionBody(version)
		if err != nil {
			return nil, nil, nil, err
		}
		version.Base, version.Body, version.Patch = true, body, nil
		kept = append(kept, version)
		member.Kinds[key] = kinds[key]
	}
	for key, kind := range member.Kinds {
		if kind != "" {
			continue
		}
		last := latestLive[key]
		if last.Revision == "" {
			return nil, nil, nil, fmt.Errorf("missing live version for historical record")
		}
		at, _ := last.Revision.Uint64()
		pin := model.Natural64(max(at, floor))
		reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &pin})
		if err != nil {
			return nil, nil, nil, err
		}
		rows, err := reader.Get(ctx, []model.Ref{last.Ref})
		closeErr := reader.Close()
		if err != nil || closeErr != nil || len(rows) != 1 {
			return nil, nil, nil, fmt.Errorf("cannot identify historical record %v: %v %v", last.Ref, err, closeErr)
		}
		member.Kinds[key] = rows[0].Kind
	}
	if err := checkMarkedCheckpoint(member.Checkpoint, nil, changes); err != nil {
		return nil, nil, nil, err
	}
	data, err := json.Marshal(member)
	return kept, changes, data, err
}

func nativeVersionBody(v driver.Version) ([]byte, error) {
	if v.Deleted {
		if len(v.Body)+len(v.Patch) != 0 {
			return nil, fmt.Errorf("native tombstone carries content")
		}
		return nil, nil
	}
	if v.Base {
		if !json.Valid(v.Body) || len(v.Patch) != 0 {
			return nil, fmt.Errorf("invalid native base")
		}
		return v.Body, nil
	}
	var ops []json.RawMessage
	if len(v.Body) != 0 || json.Unmarshal(v.Patch, &ops) != nil || len(ops) != 1 {
		return nil, fmt.Errorf("invalid native replacement patch")
	}
	var op string
	var path *string
	var value json.RawMessage
	fields := map[string]any{"op": &op, "path": &path, "value": &value}
	if err := model.DecodeLinkMembers(ops[0], fields); err != nil || len(fields) != 0 || op != "replace" || path == nil || *path != "" || !json.Valid(value) {
		return nil, fmt.Errorf("invalid native root replacement")
	}
	return value, nil
}

type markedReplay struct {
	plan driver.OfflineHistoryPlan
	seal scopemigration.Commitment
}

func readMarkedReplay(ctx context.Context, archive *dumpformat.Archive, records []driver.Record) (*markedReplay, error) {
	manifest := archive.Manifest()
	raw, ok := archive.NativeMember(dumpformat.NativeMarkedHistoryMember)
	if !ok {
		return nil, fmt.Errorf("marked restore requires retained cutover history")
	}
	var member markedHistoryMember
	if err := decodeNativeLine(raw, &member); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(member)
	if err != nil || !bytes.Equal(canonical, raw) || member.Floor == "" {
		return nil, fmt.Errorf("invalid native cutover history member")
	}
	out := &markedReplay{}
	markerID := scopemigration.MarkerID
	var marker driver.Record
	for _, row := range records {
		if row.Ref.ID == markerID {
			marker = row
			break
		}
	}
	if err := decodeNativeLine(marker.Body, &out.seal); err != nil {
		return nil, err
	}
	cutover := out.seal.Revision
	head := model.Natural(manifest.NativeHead)
	n, err := head.Uint64()
	if err != nil || n == ^uint64(0) || cutover == 0 || cutover > n {
		return nil, fmt.Errorf("invalid marked history head or boundary")
	}
	floor, err := member.Floor.Uint64()
	if err != nil {
		return nil, err
	}
	if floor >= cutover {
		return nil, driver.ErrTruncated{Floor: member.Floor}
	}
	if floor < out.seal.Pins.HistoryFloor || manifest.History == "full" && floor != 0 || manifest.History == "head" && floor != cutover-1 {
		return nil, fmt.Errorf("native replay floor differs from its history declaration")
	}
	cutoverAt := model.Natural64(cutover)
	seedRows, seedInventory, err := dumpformat.DecodeNativeIdentityRows(member.Seed, cutoverAt)
	if err != nil {
		return nil, err
	}
	identity, _ := archive.NativeMember(dumpformat.NativeIdentityMember)
	finalRows, inventory, err := dumpformat.DecodeNativeIdentityRows(identity, head)
	if err != nil {
		return nil, err
	}
	audit, seed := newAllocationHistory(inventory), newAllocationHistory(seedInventory)
	audit.marker = cutover
	if err := audit.checkSeed(seed); err != nil {
		return nil, err
	}
	state := map[string]driver.OfflineHistoryRow{}
	atCutover := map[string]driver.OfflineHistoryRow{}
	versionsData, _ := archive.NativeMember("versions.ndjson")
	var versions []driver.Version
	for _, line := range nativeLines(versionsData) {
		var v driver.Version
		if err := decodeNativeLine(line, &v); err != nil {
			return nil, err
		}
		versions = append(versions, v)
	}
	slices.SortFunc(versions, func(a, b driver.Version) int {
		if cmp, _ := a.Revision.Compare(b.Revision); cmp != 0 {
			return cmp
		}
		return strings.Compare(nativeRecordKey(nativeRecord{Ref: a.Ref}), nativeRecordKey(nativeRecord{Ref: b.Ref}))
	})
	changesData, _ := archive.NativeMember("changesets.ndjson")
	edits := map[model.Revision]map[string]model.ChangeRecord{}
	last := floor
	for _, line := range nativeLines(changesData) {
		var entry model.Changeset
		if err := decodeNativeLine(line, &entry); err != nil {
			return nil, err
		}
		last++
		if entry.Revision != model.Natural64(last) || entry.ValidateEvents() != nil {
			return nil, fmt.Errorf("native history has a gap or invalid event at %d", last)
		}
		edits[entry.Revision] = map[string]model.ChangeRecord{}
		for _, change := range entry.Changes {
			key := nativeRecordKey(nativeRecord{Ref: change.Ref})
			if _, duplicate := edits[entry.Revision][key]; duplicate {
				return nil, fmt.Errorf("native changeset repeats a record")
			}
			edits[entry.Revision][key] = change
		}
		if err := audit.check(entry, last); err != nil {
			return nil, err
		}
		out.plan.Entries = append(out.plan.Entries, entry)
	}
	if last != n {
		return nil, fmt.Errorf("native changesets end before their declared head")
	}
	if err := checkMarkedCheckpoint(member.Checkpoint, out.seal.Pins.Providers, out.plan.Entries); err != nil {
		return nil, err
	}
	out.plan.WorkflowCheckpoint = member.Checkpoint
	if err := audit.complete(); err != nil {
		return nil, err
	}
	for prefix, count := range audit.counters {
		if audit.high["root/"+prefix] != count {
			return nil, fmt.Errorf("native allocation counter differs from retained decisions")
		}
	}
	usedKinds := map[string]bool{}
	for _, v := range versions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key := nativeRecordKey(nativeRecord{Ref: v.Ref})
		kind := member.Kinds[key]
		body, err := nativeVersionBody(v)
		if err != nil {
			return nil, err
		}
		if kind == "" || !v.Ref.Branch.IsZero() {
			return nil, fmt.Errorf("native history version has no bound record kind")
		}
		usedKinds[key] = true
		previous, found := state[key]
		at, _ := v.Revision.Uint64()
		if at <= floor {
			if found || !v.Base {
				return nil, fmt.Errorf("native head archive has an invalid history baseline")
			}
		} else {
			change, ok := edits[v.Revision][key]
			if !ok || (change.Op == model.OpDelete) != v.Deleted || change.FromRevision.String() != previous.Record.Revision.String() || !v.Base && !v.Deleted && (!found || previous.Deleted) {
				return nil, fmt.Errorf("native version differs from its changeset at %s", v.Revision)
			}
			delete(edits[v.Revision], key)
		}
		if v.Ref.IsID() {
			v.Ref.Branch = model.Natural64(0)
		}
		row := driver.OfflineHistoryRow{Record: driver.Record{Ref: v.Ref, Kind: kind, Revision: v.Revision, Body: body}, Deleted: v.Deleted}
		if at >= cutover && kind == "edge" && recordimage.IsImportedSourceEdgeID(v.Ref.ID) {
			return nil, fmt.Errorf("imported source edge %q revised at or after cutover", v.Ref.ID)
		}
		if at > cutover && kind == "edge" && !v.Deleted {
			if _, err := scopemigration.DecodeStoredEdge(row.Record); err != nil {
				return nil, err
			}
		}
		state[key] = row
		if at <= cutover {
			atCutover[key] = row
		}
		out.plan.Rows = append(out.plan.Rows, row)
		out.plan.Versions = append(out.plan.Versions, v)
	}
	for _, changes := range edits {
		if len(changes) != 0 {
			return nil, fmt.Errorf("native changeset lacks a retained version")
		}
	}
	if len(usedKinds) != len(member.Kinds) {
		return nil, fmt.Errorf("native history has unused record kinds")
	}
	for _, image := range records {
		key := recordSortKey(image)
		row, exists := state[key]
		expected, _ := json.Marshal(json.RawMessage(row.Record.Body))
		if !exists || row.Deleted || row.Record.Kind != image.Kind || row.Record.Revision != image.Revision || !bytes.Equal(expected, image.Body) {
			return nil, fmt.Errorf("native history differs from head record %q", image.Ref.ID)
		}
		out.plan.Records = append(out.plan.Records, row.Record)
	}
	live := 0
	for _, row := range state {
		if !row.Deleted {
			live++
		}
		if claim := audit.names[row.Record.Ref.ID]; claim.Kind == driver.NameSlug || claim.ProviderSeal != "" {
			return nil, fmt.Errorf("native record collides with permanent spelling %q", row.Record.Ref.ID)
		}
	}
	if live != len(records) {
		return nil, fmt.Errorf("native versions contain unlisted head records")
	}
	cut := &markedArchiveReader{view: driver.View{At: &cutoverAt, Incarnation: manifest.NativeIncarnation}, image: atCutover, marker: out.plan.Entries[cutover-floor-1], seed: seedRows}
	store := markedArchiveStore{cut: cut, meta: driver.Meta{StoreID: driver.StoreID(manifest.NativeStoreID), Incarnation: manifest.NativeIncarnation, Head: head, HistoryFloor: member.Floor}}
	verified, err := scopemigration.VerifyRestorePublication(ctx, store, cut)
	if err != nil {
		return nil, err
	}
	for _, row := range out.plan.Rows {
		at, _ := row.Record.Revision.Uint64()
		if at >= cutover || row.Record.Kind != "bead" || row.Deleted {
			continue
		}
		doc, err := pipeline.DecodeDocument(row.Record.Body)
		if err != nil {
			return nil, err
		}
		ref := scopemigration.NodeRef{ID: row.Record.Ref.ID, Type: doc.Type}
		if _, err := verified.ScopesAt(max(at, floor), ref, row.Record.Body, nil); err != nil {
			return nil, err
		}
	}
	if err := scopemigration.VerifyIdentity(ctx, cut, out.seal.Pins.IndexRoots["identity"]); err != nil {
		return nil, err
	}
	if err := audit.checkSlugHistory(ctx, cut, seed, versions, out.plan.Entries, head); err != nil {
		return nil, err
	}
	if err := audit.checkCurrentSlugs(out.plan.Records); err != nil {
		return nil, err
	}
	if err := validateFormatGRestoreRecords(out.plan.Records); err != nil {
		return nil, err
	}
	recordsForEdgeValidation := out.plan.Records
	hasEdition2Ont := false
	for _, rec := range out.plan.Records {
		if rec.Kind == "ontology" && isEdition2OntologyBody(rec.Body) {
			hasEdition2Ont = true
			break
		}
	}
	if hasEdition2Ont {
		if err := validateNativeRestoreRecordsFormatG(out.plan.Records); err != nil {
			return nil, err
		}
		filtered := make([]driver.Record, 0, len(out.plan.Records))
		for _, rec := range out.plan.Records {
			if rec.Kind == "ontology" && isEdition2OntologyBody(rec.Body) {
				continue
			}
			filtered = append(filtered, rec)
		}
		recordsForEdgeValidation = filtered
	}
	validateEdges, err := service.ValidateMarkedNativeRestoreRecords(recordsForEdgeValidation)
	if err != nil {
		return nil, err
	}
	if member.Checkpoint != nil {
		items, err := workflow.ValidateOrdinaryRestoreCheckpoint(ctx, *member.Checkpoint, validateEdges)
		if err != nil {
			var refusal *model.Error
			if errors.As(err, &refusal) && refusal.Data.Hint != "" {
				return nil, fmt.Errorf("invalid marked workflow checkpoint (%s): %w", refusal.Data.Hint, err)
			}
			return nil, fmt.Errorf("invalid marked workflow checkpoint: %w", err)
		}
		for _, item := range items {
			key := nativeRecordKey(nativeRecord{Ref: model.RefByID(item.ID, "0")})
			_, ordinary := state[key]
			if audit.names[item.ID].Kind != driver.NameID || ordinary {
				return nil, fmt.Errorf("workflow item lacks its permanent spelling reservation")
			}
		}
	}
	out.plan.Meta.Head, out.plan.Meta.HistoryFloor = model.Natural64(n+1), member.Floor
	out.plan.Identity, err = replayIdentityRows(cutover, seedRows, finalRows, inventory, out.plan.Entries)
	return out, err
}

func checkMarkedCheckpoint(checkpoint *driver.Checkpoint, pins []scopemigration.ProviderPin, log []model.Changeset) error {
	var generation uint64
	var digest string
	for _, pin := range pins {
		if pin.Namespace == driver.SourcePlaneWorkflowNamespaceV1 {
			generation, digest = pin.Generation, pin.CheckpointDigest
		}
	}
	for _, entry := range log {
		if allocation := entry.ProviderAllocation; allocation != nil {
			n, _ := allocation.Generation.Uint64()
			if allocation.Namespace != driver.SourcePlaneWorkflowNamespaceV1 || n <= generation {
				return fmt.Errorf("workflow allocation generation differs from its cutover")
			}
			generation, digest = n, allocation.CheckpointDigest
		}
	}
	if checkpoint == nil {
		if generation == 0 {
			return nil
		}
		return fmt.Errorf("marked archive is missing its workflow checkpoint")
	}
	if checkpoint.Generation == 0 || checkpoint.Generation < generation || checkpoint.Generation == generation && memberDigest(checkpoint.Payload) != digest {
		return fmt.Errorf("workflow checkpoint does not cover retained provider allocations")
	}
	return nil
}

type markedArchiveStore struct {
	meta driver.Meta
	cut  *markedArchiveReader
}

func (s markedArchiveStore) Meta(context.Context) (driver.Meta, error) { return s.meta, nil }
func (s markedArchiveStore) Read(_ context.Context, v driver.View) (driver.Reader, error) {
	if v.At == nil || *v.At != *s.cut.view.At || v.Incarnation != s.meta.Incarnation {
		return nil, fmt.Errorf("unavailable native cutover image")
	}
	return s.cut, nil
}

// Only the pinned operations used by the shared cutover verifier are exposed.
type markedArchiveReader struct {
	driver.Reader
	view   driver.View
	image  map[string]driver.OfflineHistoryRow
	marker model.Changeset
	seed   []driver.DerivedRow
}

func (r *markedArchiveReader) Snapshot() driver.View { return r.view }
func (r *markedArchiveReader) Close() error          { return nil }
func (r *markedArchiveReader) Get(_ context.Context, refs []model.Ref) ([]driver.Record, error) {
	var out []driver.Record
	for _, ref := range refs {
		if row, ok := r.image[nativeRecordKey(nativeRecord{Ref: ref})]; ok && !row.Deleted {
			out = append(out, row.Record)
		}
	}
	return out, nil
}
func (r *markedArchiveReader) Query(_ context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	page := driver.Page[driver.Record]{AsOf: *r.view.At}
	for _, row := range r.image {
		if !row.Deleted && row.Record.Kind == q.Filter["kind"] {
			page.Items = append(page.Items, row.Record)
		}
	}
	return page, nil
}
func (r *markedArchiveReader) Changesets(_ context.Context, cursor *driver.Cursor, limit int) ([]model.Changeset, error) {
	if cursor == nil {
		return nil, fmt.Errorf("native cutover receipt requires a cursor")
	}
	at, _ := cursor.Revision.Uint64()
	if limit != 1 || cursor.Incarnation != r.view.Incarnation || model.Natural64(at+1) != *r.view.At {
		return nil, fmt.Errorf("unavailable native cutover receipt")
	}
	return []model.Changeset{r.marker}, nil
}
func (r *markedArchiveReader) DerivedRows(_ context.Context, table driver.DerivedTable, prefix string) ([]driver.DerivedRow, error) {
	if table != driver.DerivedReferenceIndex {
		return nil, driver.ErrUnsupported
	}
	var out []driver.DerivedRow
	for _, row := range r.seed {
		if strings.HasPrefix(row.Key, prefix) {
			out = append(out, row)
		}
	}
	return out, nil
}

func (a *allocationHistory) checkCurrentSlugs(records []driver.Record) error {
	active := map[string]bool{}
	for _, row := range records {
		if row.Kind != "bead" {
			continue
		}
		slug, err := versionSlug(driver.Version{Ref: row.Ref, Revision: row.Revision, Base: true, Body: row.Body})
		claim := a.names[row.Ref.ID]
		if err != nil || claim.Kind != driver.NameID || claim.CurrentSlug != slug {
			return fmt.Errorf("current node differs from registry: %q", row.Ref.ID)
		}
		active[slug] = true
	}
	for name, claim := range a.names {
		if claim.Kind == driver.NameSlug && claim.Retired == "" && !active[name] {
			return fmt.Errorf("live registry slug %q has no node", name)
		}
	}
	return nil
}

func replayIdentityRows(cutover uint64, seed, final []driver.DerivedRow, inventory *dumpformat.NativeIdentityInventory, changes []model.Changeset) ([]driver.LockState, error) {
	at := model.Natural64(cutover)
	type point struct {
		key      string
		revision model.Revision
	}
	rows := map[point]driver.DerivedRow{}
	for _, row := range seed {
		rows[point{row.Key, at}] = row
	}
	claims := map[point]driver.NameReservation{}
	for spelling, claim := range inventory.Names {
		key := driver.NameRegistryKey(spelling).Key
		if claim.Kind == driver.NameSlug {
			if cmp, _ := claim.From.Compare(at); cmp > 0 {
				initial := claim
				initial.Retired = ""
				claims[point{key, claim.From}] = initial
			}
			if cmp, _ := claim.Retired.Compare(at); cmp > 0 {
				claims[point{key, claim.Retired}] = claim
			}
			continue
		}
		if cmp, _ := claim.From.Compare(at); cmp > 0 {
			initial := claim
			initial.CurrentSlug = ""
			claims[point{key, claim.From}] = initial
		}
	}
	// Record ID reverse pointers at each slug assignment or retirement. Applying
	// clears first handles a rename whose two reservations share a revision.
	for _, assigning := range []bool{false, true} {
		for name, slug := range inventory.Names {
			if slug.Kind != driver.NameSlug {
				continue
			}
			revision := slug.Retired
			if assigning {
				revision = slug.From
			}
			if cmp, _ := revision.Compare(at); cmp <= 0 {
				continue
			}
			owner := inventory.Names[slug.ID]
			owner.CurrentSlug = ""
			if assigning {
				owner.CurrentSlug = name
			}
			claims[point{driver.NameRegistryKey(slug.ID).Key, revision}] = owner
		}
	}
	for p, claim := range claims {
		raw, err := json.Marshal(claim)
		if err != nil {
			return nil, err
		}
		rows[p] = driver.DerivedRow{Key: p.key, Value: raw}
	}
	for _, entry := range changes {
		for _, decision := range entry.Allocations {
			if decision.Parent != "" {
				continue
			}
			n, _ := model.Natural(decision.Counter).Uint64()
			key := "identity/v1/counter/" + decision.Prefix
			p := point{key, entry.Revision}
			if old, exists := rows[p]; exists && binary.BigEndian.Uint64(old.Value) >= n {
				continue
			}
			rows[p] = driver.DerivedRow{Key: key, Value: binary.BigEndian.AppendUint64(nil, n)}
		}
	}
	points := slices.SortedFunc(maps.Keys(rows), func(a, b point) int {
		if cmp := strings.Compare(a.key, b.key); cmp != 0 {
			return cmp
		}
		cmp, _ := a.revision.Compare(b.revision)
		return cmp
	})
	last := map[string]driver.DerivedRow{}
	output := make([]driver.LockState, 0, len(points))
	for _, p := range points {
		row := rows[p]
		key := driver.DerivedRowKey{Table: driver.DerivedReferenceIndex, Key: row.Key}
		output = append(output, driver.LockState{Key: driver.LockKey{Kind: driver.LockDerived, Derived: &key}, Derived: &row, Revision: p.revision, Present: true})
		last[p.key] = row
	}
	if len(last) != len(final) {
		return nil, fmt.Errorf("replayed registry differs from current inventory")
	}
	for _, row := range final {
		if !bytes.Equal(last[row.Key].Value, row.Value) {
			return nil, fmt.Errorf("replayed registry row differs from current inventory: %q", row.Key)
		}
	}
	return output, nil
}

func (r *markedReplay) rebind(meta driver.Meta) error {
	r.plan.Meta.StoreID, r.plan.Meta.Incarnation = meta.StoreID, meta.Incarnation
	r.plan.Meta.SchemaVersion, r.plan.Meta.State = meta.SchemaVersion, meta.State
	body, chain, err := scopemigration.RebindRestorePublication(r.seal, meta.Incarnation)
	if err != nil {
		return err
	}
	for i := range r.plan.Entries {
		entry := &r.plan.Entries[i]
		entry.Incarnation = meta.Incarnation
		if entry.Revision == model.Natural64(r.seal.Revision) {
			entry.Chain = chain
		}
	}
	reboundMarkerDigest, err := computeReboundFormatGMarkerDigest(context.Background(), r.plan.Records, nil, meta.Incarnation)
	if err != nil {
		return err
	}
	for i := range r.plan.Rows {
		if r.plan.Rows[i].Record.Ref.ID == scopemigration.MarkerID {
			r.plan.Rows[i].Record.Body = body
			r.plan.Versions[i].Body = body
		}
		if r.plan.Rows[i].Record.Kind == gedition.MarkerRecordKind && (r.plan.Rows[i].Record.Ref.ID == gedition.MarkerID || r.plan.Rows[i].Record.Ref.ID == gedition.GenesisReceiptID) {
			if err := rebindFormatGRecord(&r.plan.Rows[i].Record, meta.Incarnation, reboundMarkerDigest); err != nil {
				return err
			}
			r.plan.Versions[i].Body = r.plan.Rows[i].Record.Body
		}
	}
	for i := range r.plan.Records {
		if r.plan.Records[i].Ref.ID == scopemigration.MarkerID {
			r.plan.Records[i].Body = body
		}
		if r.plan.Records[i].Kind == gedition.MarkerRecordKind && (r.plan.Records[i].Ref.ID == gedition.MarkerID || r.plan.Records[i].Ref.ID == gedition.GenesisReceiptID) {
			if err := rebindFormatGRecord(&r.plan.Records[i], meta.Incarnation, reboundMarkerDigest); err != nil {
				return err
			}
		}
	}
	return nil
}
