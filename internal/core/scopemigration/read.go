package scopemigration

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

type pointReader interface {
	Get(context.Context, []model.Ref) ([]driver.Record, error)
}

func getRecord(ctx context.Context, r pointReader, id, kind string) (driver.Record, error) {
	rows, err := r.Get(ctx, []model.Ref{{ID: id}})
	if err != nil {
		return driver.Record{}, err
	}
	if len(rows) != 1 || rows[0].Kind != kind || rows[0].Ref.ID != id || !rows[0].Ref.Branch.IsZero() {
		return driver.Record{}, fmt.Errorf("missing %s record %q", kind, id)
	}
	return rows[0], nil
}

// DecodeStoredEdge binds a standalone edge body to its physical record. Edges
// created by the migration also encode their relation and typed endpoints in
// the record ID. Ordinary standalone edges may have opaque physical IDs.
func DecodeStoredEdge(row driver.Record) (Edge, error) {
	if row.Kind != "edge" || row.Ref.Validate() != nil || !row.Ref.IsID() || !row.Ref.Branch.IsZero() ||
		!named(row.Ref.ID) || recordimage.IsImportedSourceEdgeID(row.Ref.ID) {
		return Edge{}, fmt.Errorf("invalid physical edge identity")
	}
	edge, err := recordimage.DecodeEdge(row.Body)
	if err != nil {
		return Edge{}, fmt.Errorf("edge %q: %w", row.Ref.ID, err)
	}
	if model.Natural64(edge.Revision) != row.Revision {
		return Edge{}, fmt.Errorf("edge %q revision differs from storage", row.Ref.ID)
	}
	if strings.HasPrefix(row.Ref.ID, MarkerID+"/edge/") && row.Ref.ID != edgeID(edge) {
		return Edge{}, fmt.Errorf("edge %q differs from its migration record key", row.Ref.ID)
	}
	return edge, nil
}

func isPreCutoverImportedSourceEdge(row driver.Record, cutover model.Revision) (bool, error) {
	if row.Kind != "edge" || !recordimage.IsImportedSourceEdgeID(row.Ref.ID) {
		return false, nil
	}
	if row.Ref.Validate() != nil || !row.Ref.IsID() || !row.Ref.Branch.IsZero() ||
		row.Revision.Validate() != nil || row.Revision.IsZero() || row.Revision.String() != string(row.Revision) {
		return false, fmt.Errorf("invalid imported source edge identity or revision for %q", row.Ref.ID)
	}
	if order, err := row.Revision.Compare(cutover); err != nil || order >= 0 {
		return false, fmt.Errorf("imported source edge %q revised at or after cutover", row.Ref.ID)
	}
	return true, nil
}

// ScopeProjects is the immutable correspondence between cutover target IDs
// and the legacy routing keys needed by the installed authorization and
// workflow adapters. Newly created targets route by their immutable ID.
type ScopeProjects struct {
	projects map[string]string
	names    map[string]bool
}

// ReadScopeProjects binds only the selector routing dictionary at lease
// acquisition. The mapping also contains historical rows, so reading or
// decoding it on a page or claim would make that operation corpus-sized.
func ReadScopeProjects(ctx context.Context, reader driver.Reader, epoch *Commitment) (*ScopeProjects, error) {
	if epoch == nil || reader.Snapshot().Incarnation != epoch.Pins.Incarnation {
		return nil, fmt.Errorf("scope routing requires the authenticated migration")
	}
	row, err := getRecord(ctx, reader, MappingID, "migration")
	if err != nil {
		return nil, err
	}
	if row.Revision != model.Natural64(epoch.Revision) || bytesHash(row.Body) != epoch.MappingDigest {
		return nil, fmt.Errorf("scope routing differs from the sealed migration mapping")
	}
	var image struct {
		Bindings []Binding `json:"bindings"`
	}
	if err := json.Unmarshal(row.Body, &image); err != nil {
		return nil, err
	}
	routes := &ScopeProjects{projects: make(map[string]string, len(image.Bindings)), names: make(map[string]bool, len(image.Bindings))}
	for _, binding := range image.Bindings {
		id, name := binding.Target.ID, binding.SourceName
		if !named(id) || !named(name) || routes.projects[id] != "" || routes.names[name] {
			return nil, fmt.Errorf("ambiguous archived scope routing")
		}
		routes.projects[id] = name
		routes.names[name] = true
	}
	return routes, nil
}

func (r *ScopeProjects) Project(id string) (string, bool) {
	if r == nil || !named(id) {
		return "", false
	}
	if name, ok := r.projects[id]; ok {
		return name, true
	}
	// Do not interpret a newly created ID as another target's legacy name.
	if r.names[id] {
		return "", false
	}
	return id, true
}

func eachRecord(ctx context.Context, r driver.Reader, kind string, visit func(driver.Record) error) error {
	var cursor *driver.Cursor
	for {
		page, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": kind}, Limit: 1000, Cursor: cursor})
		if err != nil {
			return err
		}
		v := r.Snapshot()
		if v.At == nil || page.AsOf.String() != v.At.String() {
			return fmt.Errorf("record scan changed revision")
		}
		for _, row := range page.Items {
			if err := ctx.Err(); err != nil {
				return err
			}
			if row.Kind != kind || !row.Ref.IsID() || !row.Ref.Branch.IsZero() {
				return fmt.Errorf("record scan returned invalid row")
			}
			if err := visit(row); err != nil {
				return err
			}
		}
		if page.NextCursor == nil {
			return nil
		}
		if cursor != nil {
			n, err := page.NextCursor.Index.Compare(cursor.Index)
			if err != nil || n <= 0 {
				return fmt.Errorf("nonadvancing pinned scan")
			}
		}
		cursor = page.NextCursor
	}
}

// IdentityReader permits both driver snapshots and Writer-tracked point reads.
// Observing the marker also fences its absence against a concurrent cutover.
type IdentityReader interface {
	pointReader
	Snapshot() driver.View
	Observe(context.Context, []driver.LockKey) ([]driver.LockState, error)
}

// IdentityStore supplies only the retained history needed to authenticate the marker.
type IdentityStore interface {
	Meta(context.Context) (driver.Meta, error)
	Read(context.Context, driver.View) (driver.Reader, error)
}

// IdentityVerifier caches the cold verification of the immutable spelling inventory
// at R. Every call still observes the marker (including absence) in its own
// pinned reader and checks receipt retention before reusing a proof.
type IdentityVerifier struct {
	store IdentityStore
	proof atomic.Pointer[identityProof]
}

type identityProof struct {
	markerDigest string
	seal         Commitment
}

func NewIdentityVerifier(store IdentityStore) *IdentityVerifier {
	return &IdentityVerifier{store: store}
}

func (p *identityProof) detached() *Commitment {
	seal := p.seal
	seal.Pins.IndexRoots = maps.Clone(seal.Pins.IndexRoots)
	seal.Pins.Providers = slices.Clone(seal.Pins.Providers)
	for i := range seal.Pins.Providers {
		seal.Pins.Providers[i].LegacyNullReceipts = slices.Clone(seal.Pins.Providers[i].LegacyNullReceipts)
	}
	return &seal
}

// IdentityEpoch returns nil before publication. A deleted marker, an ordinary
// ontology edit, or a marker without its independent migration receipt cannot
// enable the post-cutover allocator. This one-shot variant also verifies the
// archived spelling inventory, as required by dump and repair operations.
func IdentityEpoch(ctx context.Context, store driver.Store, reader IdentityReader) (*Commitment, error) {
	return NewIdentityVerifier(store).Epoch(ctx, reader)
}

func (verifier *IdentityVerifier) Epoch(ctx context.Context, reader IdentityReader) (*Commitment, error) {
	return verifier.epoch(ctx, reader, false)
}

// Coverage predates the permanent name registry. Older epochs still need
// the archived publication proof and never qualify for identity allocation.
func (verifier *IdentityVerifier) epoch(ctx context.Context, reader IdentityReader, allowLegacy bool) (*Commitment, error) {
	v := reader.Snapshot()
	if v.At == nil || !v.Branch.IsZero() {
		return nil, fmt.Errorf("pinned branch-zero view required")
	}
	ref := model.RefByID(MarkerID, model.Natural64(0))
	key := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
	states, err := reader.Observe(ctx, []driver.LockKey{key})
	if err != nil {
		return nil, err
	}
	if len(states) != 1 || states[0].Key.Kind != key.Kind || states[0].Key.Ref == nil ||
		states[0].Key.Ref.ID != MarkerID || !states[0].Key.Ref.Branch.IsZero() {
		return nil, fmt.Errorf("missing migration marker observation")
	}
	if !states[0].Present {
		if !states[0].Revision.IsZero() {
			return nil, fmt.Errorf("migration marker was removed")
		}
		return nil, nil
	}
	if verifier == nil || verifier.store == nil {
		return nil, fmt.Errorf("%w: authenticating a published migration requires its retained history", driver.ErrUnsupported)
	}
	store := verifier.store
	marker, err := getRecord(ctx, reader, MarkerID, "migration")
	if err != nil {
		return nil, err
	}
	if marker.Revision.String() != states[0].Revision.String() {
		return nil, fmt.Errorf("migration marker observation changed")
	}
	at, err := v.At.Compare(marker.Revision)
	if err != nil || at < 0 {
		return nil, fmt.Errorf("migration marker is newer than the pinned snapshot")
	}
	markerDigest := bytesHash(marker.Body)
	if known := verifier.proof.Load(); known != nil && known.markerDigest == markerDigest && v.Incarnation == known.seal.Pins.Incarnation && marker.Revision.String() == model.Natural64(known.seal.Revision).String() {
		meta, err := store.Meta(ctx)
		if err != nil {
			return nil, err
		}
		if string(meta.StoreID) != known.seal.Pins.StoreID || v.Incarnation != meta.Incarnation {
			return nil, driver.ErrIncarnationChanged{From: v.Incarnation, To: meta.Incarnation}
		}
		retained, err := meta.HistoryFloor.Compare(marker.Revision)
		if err != nil {
			return nil, err
		}
		if retained >= 0 {
			return nil, driver.ErrTruncated{Floor: meta.HistoryFloor}
		}
		if allowLegacy || validDigest(known.seal.Pins.IndexRoots["identity"]) {
			return known.detached(), nil
		}
		return nil, fmt.Errorf("%w: migration did not seal the permanent name registry", driver.ErrUnsupported)
	}
	seal, err := verifyEpoch(ctx, store, v, marker)
	if err != nil {
		return nil, err
	}
	digest := seal.Pins.IndexRoots["identity"]
	if !allowLegacy || digest != "" {
		if !validDigest(digest) {
			return nil, fmt.Errorf("%w: migration did not seal the permanent name registry", driver.ErrUnsupported)
		}
		rev := model.Natural64(seal.Revision)
		origin, err := store.Read(ctx, driver.View{Incarnation: v.Incarnation, At: &rev})
		if err != nil {
			return nil, err
		}
		defer origin.Close()
		if err := VerifyIdentity(ctx, origin, digest); err != nil {
			return nil, err
		}
	}
	known := &identityProof{markerDigest: markerDigest, seal: seal}
	verifier.proof.Store(known)
	return known.detached(), nil
}

// EdgeID returns the immutable standalone edge record identity.
func EdgeID(edge Edge) string { return edgeID(edge) }

func verifyPublicationReceipt(set model.Changeset, marker driver.Record, seal Commitment) error {
	if marker.Kind != "migration" || marker.Ref.ID != MarkerID || !marker.Ref.Branch.IsZero() ||
		set.Kind != model.ChangesetMigration || !set.Branch.IsZero() || marker.Revision != set.Revision ||
		seal.Class != Class || seal.Revision == 0 || seal.Revision != seal.Pins.Head+1 ||
		model.Natural64(seal.Revision) != set.Revision || seal.Pins.Incarnation != set.Incarnation ||
		!slices.Equal(set.Chain, receiptChain(marker.Body)) ||
		!slices.ContainsFunc(set.Changes, func(c model.ChangeRecord) bool {
			return c.Op == model.OpCreate && c.Ref.Branch.IsZero() && c.Ref.ID == MarkerID && c.FromRevision.IsZero()
		}) {
		return fmt.Errorf("cutover marker differs from independent migration changeset receipt")
	}
	return nil
}

func observePublicationMarker(ctx context.Context, reader IdentityReader) (*driver.Record, error) {
	view := reader.Snapshot()
	if view.At == nil || !view.Branch.IsZero() {
		return nil, fmt.Errorf("pinned branch-zero view required")
	}
	ref := model.RefByID(MarkerID, model.Natural64(0))
	key := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
	states, err := reader.Observe(ctx, []driver.LockKey{key})
	if err != nil {
		return nil, err
	}
	if len(states) != 1 || states[0].Key.Kind != key.Kind || states[0].Key.Ref == nil ||
		states[0].Key.Ref.ID != MarkerID || !states[0].Key.Ref.Branch.IsZero() {
		return nil, fmt.Errorf("missing migration marker observation")
	}
	if !states[0].Present {
		if !states[0].Revision.IsZero() {
			return nil, fmt.Errorf("migration marker was removed")
		}
		return nil, nil
	}
	marker, err := getRecord(ctx, reader, MarkerID, "migration")
	if err != nil {
		return nil, err
	}
	if marker.Revision != states[0].Revision {
		return nil, fmt.Errorf("migration marker observation changed")
	}
	return &marker, nil
}

// verifyEpoch checks the immutable changeset before trusting any marker
// values. Verifying epoch admission does not require scanning membership rows.
func verifyEpoch(ctx context.Context, store IdentityStore, v driver.View, marker driver.Record) (Commitment, error) {
	var seal Commitment
	if err := strict(marker.Body, &seal); err != nil {
		return Commitment{}, err
	}
	r := model.Natural64(seal.Revision)
	at, err := v.At.Compare(r)
	if err != nil || seal.Revision == 0 || at < 0 || marker.Revision.String() != r.String() || v.Incarnation != seal.Pins.Incarnation {
		return Commitment{}, fmt.Errorf("invalid stored cutover revision or incarnation")
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		return Commitment{}, err
	}
	if string(meta.StoreID) != seal.Pins.StoreID || meta.Incarnation != v.Incarnation {
		return Commitment{}, fmt.Errorf("migration marker belongs to another store")
	}
	floor, err := meta.HistoryFloor.Compare(r)
	if err != nil {
		return Commitment{}, err
	}
	if floor >= 0 {
		return Commitment{}, fmt.Errorf("migration receipt requires retained changesets from revision %d: %w", seal.Revision-1, driver.ErrTruncated{Floor: meta.HistoryFloor})
	}
	if seal.Class != Class || seal.Revision != seal.Pins.Head+1 ||
		!validDigest(seal.PlanDigest) || !validDigest(seal.ConfigDigest) || !validDigest(seal.SourceDigest) ||
		!validDigest(seal.MappingDigest) || !validDigest(seal.EdgesDigest) || len(seal.Pins.IndexRoots) == 0 {
		return Commitment{}, fmt.Errorf("invalid identity epoch commitment")
	}
	if _, err := normalizedPins(seal.Pins); err != nil {
		return Commitment{}, err
	}
	origin, err := store.Read(ctx, driver.View{Incarnation: v.Incarnation, At: &r})
	if err != nil {
		return Commitment{}, err
	}
	defer origin.Close()
	originalMarker, err := getRecord(ctx, origin, MarkerID, "migration")
	if err != nil {
		return Commitment{}, err
	}
	if !bytes.Equal(marker.Body, originalMarker.Body) {
		return Commitment{}, fmt.Errorf("cutover marker differs from archived revision")
	}
	// Verify the independent history receipt before trusting any marker pins.
	rows, err := origin.Changesets(ctx, &driver.Cursor{Incarnation: v.Incarnation, Revision: model.Natural64(seal.Revision - 1), Index: model.Natural64(0)}, 1)
	if err != nil {
		return Commitment{}, err
	}
	if len(rows) != 1 {
		return Commitment{}, fmt.Errorf("cutover marker differs from independent migration changeset receipt")
	}
	if err := verifyPublicationReceipt(rows[0], marker, seal); err != nil {
		return Commitment{}, err
	}
	target, err := getRecord(ctx, origin, seal.Pins.SourceOntologyID, "ontology")
	if err != nil {
		return Commitment{}, err
	}
	if target.Revision.String() != r.String() || bytesHash(target.Body) != seal.TargetOntologyDigest {
		return Commitment{}, fmt.Errorf("cutover ontology absent at publication")
	}
	body, err := ontology.DecodeSource(target.Body)
	if err != nil {
		return Commitment{}, err
	}
	snapshot, problems := body.Candidate(r)
	if len(problems) != 0 || snapshot.Digest() != seal.Pins.OntologyDigest || snapshot.MigrationRevision().String() != r.String() {
		return Commitment{}, fmt.Errorf("archived ontology commitment mismatch")
	}
	// Slice 3 sealed the scope graph before permanent node identity existed.
	// Replaying those receipts uses their original catalog contract.
	if seal.Pins.IndexRoots["identity"] != "" {
		if err := snapshot.ValidateTitleAliases(); err != nil {
			return Commitment{}, err
		}
	}
	return seal, nil
}

// VerifyRestorePublication checks the original marker, receipt, ontology,
// mapping and edges on the retained cutover image before restore publication.
func VerifyRestorePublication(ctx context.Context, store IdentityStore, reader driver.Reader) (*Replay, error) {
	v := reader.Snapshot()
	if v.At == nil || !v.Branch.IsZero() {
		return nil, fmt.Errorf("pinned branch-zero view required")
	}
	marker, err := getRecord(ctx, reader, MarkerID, "migration")
	if err != nil {
		return nil, err
	}
	seal, err := verifyEpoch(ctx, store, v, marker)
	if err != nil {
		return nil, err
	}
	return openVerifiedPublication(ctx, store, reader, marker, seal)
}

// RebindRestorePublication binds an already verified publication to the new
// incarnation. The original plan and input commitments stay as provenance.
func RebindRestorePublication(seal Commitment, incarnation string) ([]byte, []string, error) {
	seal.Pins.Incarnation = incarnation
	raw, err := json.Marshal(seal)
	if err != nil {
		return nil, nil, err
	}
	return raw, receiptChain(raw), nil
}

// PublicationVerifier caches the immutable archive authenticated at one
// cutover. Each use still observes the marker at the requested head and
// checks the current store identity and retained history.
type PublicationVerifier struct {
	store IdentityStore
	proof atomic.Pointer[publicationProof]
}

type publicationKey struct {
	storeID      driver.StoreID
	incarnation  string
	revision     string
	markerDigest string
}

type publicationProof struct {
	key    publicationKey
	replay *Replay
}

func NewPublicationVerifier(store IdentityStore) *PublicationVerifier {
	return &PublicationVerifier{store: store}
}

func (v *PublicationVerifier) Open(ctx context.Context, reader driver.Reader) (*Replay, error) {
	marker, err := observePublicationMarker(ctx, reader)
	if err != nil || marker == nil {
		return nil, err
	}
	meta, err := v.store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	view := reader.Snapshot()
	if meta.Incarnation != view.Incarnation {
		return nil, driver.ErrIncarnationChanged{From: view.Incarnation, To: meta.Incarnation}
	}
	at, err := view.At.Compare(marker.Revision)
	if err != nil || at < 0 {
		return nil, fmt.Errorf("migration marker is newer than the pinned snapshot")
	}
	retained, err := meta.HistoryFloor.Compare(marker.Revision)
	if err != nil {
		return nil, err
	}
	if retained >= 0 {
		return nil, driver.ErrTruncated{Floor: meta.HistoryFloor}
	}
	key := publicationKey{meta.StoreID, view.Incarnation, marker.Revision.String(), bytesHash(marker.Body)}
	if known := v.proof.Load(); known != nil && known.key == key {
		// Preserve the cold path's mapping check in the current view.
		if err := verifySealedMapping(ctx, reader, known.replay.seal); err != nil {
			return nil, err
		}
		return known.replay, nil
	}
	replay, err := authenticatePublication(ctx, v.store, reader, *marker)
	if err != nil {
		return nil, err
	}
	if replay.seal.Pins.StoreID != string(key.storeID) {
		return nil, fmt.Errorf("migration marker belongs to another store")
	}
	v.proof.Store(&publicationProof{key: key, replay: replay})
	return replay, nil
}

func verifySealedMapping(ctx context.Context, reader pointReader, seal Commitment) error {
	mapping, err := getRecord(ctx, reader, MappingID, "migration")
	if err != nil {
		return err
	}
	if mapping.Revision != model.Natural64(seal.Revision) || bytesHash(mapping.Body) != seal.MappingDigest {
		return fmt.Errorf("sealed mapping differs from the archived revision")
	}
	return nil
}

// OpenPublication authenticates the retained publication from a pinned head,
// including the original ontology, mapping and complete edge image at R.
func OpenPublication(ctx context.Context, store IdentityStore, reader driver.Reader) (*Replay, error) {
	marker, err := observePublicationMarker(ctx, reader)
	if err != nil || marker == nil {
		return nil, err
	}
	return authenticatePublication(ctx, store, reader, *marker)
}

func authenticatePublication(ctx context.Context, store IdentityStore, reader driver.Reader, marker driver.Record) (*Replay, error) {
	seal, err := verifyEpoch(ctx, store, reader.Snapshot(), marker)
	if err != nil {
		return nil, err
	}
	at := model.Natural64(seal.Pins.Head)
	previous, err := store.Read(ctx, driver.View{Incarnation: seal.Pins.Incarnation, At: &at})
	if err != nil {
		return nil, err
	}
	defer previous.Close()
	view := previous.Snapshot()
	if view.At == nil || view.At.String() != at.String() || view.Incarnation != seal.Pins.Incarnation || !view.Branch.IsZero() {
		return nil, fmt.Errorf("invalid pre-cutover ontology snapshot")
	}
	source, err := getRecord(ctx, previous, seal.Pins.SourceOntologyID, "ontology")
	if err != nil {
		return nil, err
	}
	if source.Revision.String() != model.Natural64(seal.Pins.OntologyRevision).String() || bytesHash(source.Body) != seal.Pins.SourceOntologyDigest {
		return nil, fmt.Errorf("pre-cutover ontology differs from its publication pin")
	}
	return openVerifiedPublication(ctx, store, reader, marker, seal)
}

func openStore(ctx context.Context, store IdentityStore, reader driver.Reader) (*Replay, error) {
	replay, err := OpenPublication(ctx, store, reader)
	if err == nil && replay == nil {
		return nil, driver.ErrNotFound
	}
	return replay, err
}

func openVerifiedPublication(ctx context.Context, store IdentityStore, reader driver.Reader, marker driver.Record, seal Commitment) (*Replay, error) {
	v := reader.Snapshot()
	r := model.Natural64(seal.Revision)
	origin := reader
	var err error
	if v.At.String() != r.String() {
		history, err := store.Read(ctx, driver.View{Incarnation: v.Incarnation, At: &r})
		if err != nil {
			return nil, err
		}
		origin = history
		defer origin.Close()
	}
	mapping, err := getRecord(ctx, reader, MappingID, "migration")
	if err != nil {
		return nil, err
	}
	if mapping.Revision.String() != r.String() {
		return nil, fmt.Errorf("sealed mapping revised after cutover")
	}
	var edgeBodies [][]byte
	err = eachRecord(ctx, origin, "edge", func(row driver.Record) error {
		if imported, err := isPreCutoverImportedSourceEdge(row, r); err != nil || imported {
			return err
		}
		e, err := DecodeStoredEdge(row)
		if err != nil {
			return err
		}
		if row.Revision.String() == r.String() {
			if row.Ref.ID != edgeID(e) {
				return fmt.Errorf("invalid cutover edge key")
			}
			edgeBodies = append(edgeBodies, row.Body)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return Open(seal, marker.Body, mapping.Body, edgeBodies)
}

// ReadOverlayContexts returns the member side of ReadOverlayBindings.
func ReadOverlayContexts(ctx context.Context, store driver.Store, reader driver.Reader, snapshot ontology.Snapshot) (map[string]string, error) {
	source, _, err := ReadOverlayBindings(ctx, store, reader, snapshot)
	return source, err
}

// ReadOverlayBindings reads the sealed provider projection at the cutover
// revision. Later graph revisions require their own joint provider observation.
func ReadOverlayBindings(ctx context.Context, store driver.Store, reader driver.Reader, snapshot ontology.Snapshot) (map[string]string, map[string]string, error) {
	replay, err := openStore(ctx, store, reader)
	if err != nil {
		return nil, nil, err
	}
	if *reader.Snapshot().At != model.Natural64(replay.seal.Revision) {
		return nil, nil, fmt.Errorf("%w: pinned provider inventory required after cutover", scopeclosure.ErrCoverage)
	}
	return readBindings(ctx, reader, snapshot, replay, nil, nil)
}

// ReadPinnedOverlayBindings uses the inventory produced by a trusted workflow
// scan of the same pinned graph and checkpoint. This includes a provider-only
// generation advance at the same core head. Historical readers without that
// exact joint observation cannot substitute today's namespace. The host
// admits any other physical namespaces and fences the complete namespace set
// when publishing the resulting certification.
func ReadPinnedOverlayBindings(ctx context.Context, store driver.Store, reader driver.CheckpointInventory, snapshot ontology.Snapshot, provider workflow.ScopeCheckpointInventory) (map[string]string, map[string]string, error) {
	members, targets, _, err := ReadPinnedOverlayInputs(ctx, store, reader, snapshot, provider)
	return members, targets, err
}

// ReadPinnedOverlayInputs also supplies the original bindings from the
// verified cutover mapping. A prospective type change can turn an existing
// node into a scope again while preserving its independent target workflow.
func ReadPinnedOverlayInputs(ctx context.Context, store driver.Store, reader driver.CheckpointInventory, snapshot ontology.Snapshot, provider workflow.ScopeCheckpointInventory) (map[string]string, map[string]string, map[string]string, error) {
	bindings, err := ReadPinnedOverlayCatalog(ctx, store, reader, snapshot, provider)
	return bindings.Members, bindings.Targets, bindings.OriginalTargets, err
}

type OverlayCatalog struct {
	Members, Targets, OriginalTargets map[string]string
	Identity                          bool
}

// ReadPinnedOverlayCatalog returns the scope bindings and format certified by
// the same receipt. A scope-only publication does not activate identity rules.
func ReadPinnedOverlayCatalog(ctx context.Context, store driver.Store, reader driver.CheckpointInventory, snapshot ontology.Snapshot, provider workflow.ScopeCheckpointInventory) (OverlayCatalog, error) {
	return ReadPinnedOverlayImages(ctx, store, reader, snapshot, provider, nil)
}

// ReadPinnedOverlayImages optionally visits each validated current partition
// while resolving its bindings. The caller must discard projections on error.
func ReadPinnedOverlayImages(ctx context.Context, store driver.Store, reader driver.CheckpointInventory, snapshot ontology.Snapshot, provider workflow.ScopeCheckpointInventory, visit func(scopeclosure.Image)) (OverlayCatalog, error) {
	replay, err := openStore(ctx, store, reader)
	if err != nil {
		return OverlayCatalog{}, err
	}
	return readPinnedOverlayCatalog(ctx, reader, snapshot, provider, replay, visit)
}

func readPinnedOverlayCatalog(ctx context.Context, reader driver.CheckpointInventory, snapshot ontology.Snapshot, provider workflow.ScopeCheckpointInventory, replay *Replay, visit func(scopeclosure.Image)) (OverlayCatalog, error) {
	v := reader.Snapshot()
	head := driver.CoreSnapshotExpectation{StoreID: driver.StoreID(replay.seal.Pins.StoreID), Incarnation: v.Incarnation, Head: *v.At}
	if err := provider.VerifySnapshot(reader, head); err != nil {
		return OverlayCatalog{}, err
	}
	return readVerifiedOverlayCatalog(ctx, reader, snapshot, provider, replay, visit)
}

// readVerifiedOverlayCatalog requires the caller to have authenticated the
// provider image against this view, including its projected graph head.
func readVerifiedOverlayCatalog(ctx context.Context, reader driver.CheckpointInventory, snapshot ontology.Snapshot, provider workflow.ScopeCheckpointInventory, replay *Replay, visit func(scopeclosure.Image)) (OverlayCatalog, error) {
	binding := provider.PlanDigest
	if binding == "" {
		binding = provider.Namespace.Key
	}
	for _, pin := range replay.seal.Pins.Providers {
		if pin.Binding != binding || pin.Namespace != provider.Namespace.Key || pin.Generation > provider.Namespace.Expected || pin.OriginDigest != provider.OriginSHA256 ||
			(pin.Generation == provider.Namespace.Expected && pin.CheckpointDigest != provider.CheckpointSHA256) {
			return OverlayCatalog{}, fmt.Errorf("provider inventory lineage differs from cutover")
		}
	}
	members, targets, err := readBindings(ctx, reader, snapshot, replay, &provider, visit)
	if err != nil {
		return OverlayCatalog{}, err
	}
	return OverlayCatalog{Members: members, Targets: targets, OriginalTargets: replay.targetWorkflows(), Identity: replay.seal.Pins.IndexRoots["identity"] != ""}, nil
}

func readBindings(ctx context.Context, reader driver.Reader, snapshot ontology.Snapshot, replay *Replay, provider *workflow.ScopeCheckpointInventory, visit func(scopeclosure.Image)) (map[string]string, map[string]string, error) {
	v := reader.Snapshot()
	source, err := getRecord(ctx, reader, replay.seal.Pins.SourceOntologyID, "ontology")
	if err != nil {
		return nil, nil, err
	}
	doc, err := ontology.DecodeSource(source.Body)
	if err != nil {
		return nil, nil, err
	}
	installed, problems := doc.Candidate(source.Revision)
	if len(problems) != 0 || installed.Digest() != snapshot.Digest() {
		return nil, nil, fmt.Errorf("installed scope declarations differ from reader ontology")
	}
	overlayByScope := replay.targetWorkflows()
	limits := scopeclosure.PublicationLimits()
	if visit != nil {
		limits = scopeclosure.DefaultLimits()
	}
	nodes := []scopeclosure.Node{}
	nodeTypes := map[string]string{}
	err = eachRecord(ctx, reader, "bead", func(row driver.Record) error {
		if len(nodes) >= limits.MaxWork {
			return scopeclosure.ErrBudget
		}
		n, err := scopeprojection.MigratedEndpoint(row)
		if err != nil {
			return err
		}
		if nodeTypes[n.ID] != "" {
			return fmt.Errorf("duplicate node %q", n.ID)
		}
		n.Overlay = overlayByScope[n.ID]
		nodeTypes[n.ID] = n.Type
		nodes = append(nodes, n)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	providerStatuses := map[string]string{}
	addProviderNode := func(id, typ, status string, revision model.Revision) error {
		if len(nodes) >= limits.MaxWork {
			return scopeclosure.ErrBudget
		}
		if nodeTypes[id] != "" {
			return fmt.Errorf("provider-owned node shadows ordinary or provider ID %q", id)
		}
		if !named(id) || !named(typ) || !named(status) {
			return fmt.Errorf("missing pinned provider identity or status")
		}
		nodes = append(nodes, scopeclosure.Node{ID: id, Type: typ, Status: status, Revision: revision})
		nodeTypes[id] = typ
		providerStatuses[id] = status
		return nil
	}
	if provider != nil {
		for _, item := range provider.Items {
			if err := addProviderNode(item.ID, item.Type, item.Status, *v.At); err != nil {
				return nil, nil, err
			}
		}
	} else {
		for _, p := range replay.mapping.ProviderNodes {
			if err := addProviderNode(p.ID, p.Type, p.Status, *v.At); err != nil {
				return nil, nil, err
			}
		}
		for _, p := range replay.mapping.Routes {
			if !p.Live {
				continue
			}
			if existing := nodeTypes[p.ID]; existing != "" {
				if existing != p.Type {
					return nil, nil, fmt.Errorf("conflicting archived provider target %q", p.ID)
				}
				continue
			}
			if p.Durable {
				return nil, nil, fmt.Errorf("missing promoted target %q", p.ID)
			}
			if err := addProviderNode(p.ID, p.Type, p.Status, *v.At); err != nil {
				return nil, nil, err
			}
		}
	}
	edges := []scopeclosure.Edge{}
	cutover := model.Natural64(replay.seal.Revision)
	scanned := 0
	err = eachRecord(ctx, reader, "edge", func(row driver.Record) error {
		scanned++
		if len(nodes)+scanned > limits.MaxWork {
			return scopeclosure.ErrBudget
		}
		if imported, err := isPreCutoverImportedSourceEdge(row, cutover); err != nil || imported {
			return err
		}
		e, err := DecodeStoredEdge(row)
		if err != nil {
			return err
		}
		if !e.Archived && (nodeTypes[e.Source.ID] != e.Source.Type || nodeTypes[e.Target.ID] != e.Target.Type) {
			return fmt.Errorf("missing or conflicting typed edge endpoint")
		}
		edges = append(edges, scopeclosure.Edge{Source: e.Source.ID, Target: e.Target.ID, Kind: e.Kind, Relation: e.Relation, Properties: e.Properties, Archived: e.Archived, Revision: row.Revision})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	binding := scopeclosure.Binding{StoreID: replay.seal.Pins.StoreID, Incarnation: v.Incarnation, Revision: *v.At, OntologyRevision: source.Revision}
	resolveStatus := func(node scopeclosure.Node, e ontology.Effective) (string, error) {
		state, ok := providerStatuses[node.ID]
		if !ok {
			return node.Status, nil
		}
		status, ok := scopeprojection.ProviderStatus(e, node.Type, state)
		if !ok {
			return "", fmt.Errorf("provider node %q has no declared workflow status for %q", node.ID, state)
		}
		return status, nil
	}
	return scopeclosure.ResolveOverlayImages(ctx, snapshot, binding, nodes, edges, limits, resolveStatus, visit)
}

func (r *Replay) targetWorkflows() map[string]string {
	bound := make(map[string]string, len(r.bindings))
	for name, ref := range r.bindings {
		bound[ref.ID] = name
	}
	return bound
}

func IdentityDigest(facts []driver.NameFact) (string, error) {
	b, err := json.Marshal(facts)
	if err != nil {
		return "", err
	}
	return bytesHash(b), nil
}

func VerifyIdentity(ctx context.Context, r driver.Reader, expected string) error {
	rows, err := r.DerivedRows(ctx, driver.DerivedReferenceIndex, driver.NameRegistryPrefix)
	if err != nil {
		return err
	}
	facts := make([]driver.NameFact, 0, len(rows))
	for _, row := range rows {
		name, claim, err := driver.DecodeNameReservation(row)
		if err != nil {
			return err
		}
		facts = append(facts, driver.NameFact{Spelling: name, Claim: claim})
	}
	slices.SortFunc(facts, func(a, b driver.NameFact) int { return cmp.Compare(a.Spelling, b.Spelling) })
	got, err := IdentityDigest(facts)
	if err != nil {
		return err
	}
	if got != expected {
		return fmt.Errorf("reopened ID and slug reservations differ from the sealed migration")
	}
	return nil
}
