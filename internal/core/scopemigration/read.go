package scopemigration

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func getRecord(ctx context.Context, r driver.Reader, id, kind string) (driver.Record, error) {
	rows, err := r.Get(ctx, []model.Ref{{ID: id}})
	if err != nil {
		return driver.Record{}, err
	}
	if len(rows) != 1 || rows[0].Kind != kind || rows[0].Ref.ID != id || !rows[0].Ref.Branch.IsZero() {
		return driver.Record{}, fmt.Errorf("missing %s record %q", kind, id)
	}
	return rows[0], nil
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

func openStore(ctx context.Context, store driver.Store, reader driver.Reader) (*Replay, error) {
	v := reader.Snapshot()
	if v.At == nil || !v.Branch.IsZero() {
		return nil, fmt.Errorf("pinned branch-zero view required")
	}
	marker, err := getRecord(ctx, reader, MarkerID, "migration")
	if err != nil {
		return nil, err
	}
	var seal Commitment
	if err := strict(marker.Body, &seal); err != nil {
		return nil, err
	}
	r := model.Natural64(seal.Revision)
	at, err := v.At.Compare(r)
	if err != nil || seal.Revision == 0 || at < 0 || marker.Revision.String() != r.String() || v.Incarnation != seal.Pins.Incarnation {
		return nil, fmt.Errorf("invalid stored cutover revision or incarnation")
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	if string(meta.StoreID) != seal.Pins.StoreID || meta.Incarnation != v.Incarnation {
		return nil, fmt.Errorf("migration marker belongs to another store")
	}
	floor, err := meta.HistoryFloor.Compare(r)
	if err != nil {
		return nil, err
	}
	if floor >= 0 {
		return nil, fmt.Errorf("migration receipt requires retained changesets from revision %d: %w", seal.Revision-1, driver.ErrTruncated{Floor: meta.HistoryFloor})
	}
	origin := reader
	if at > 0 {
		origin, err = store.Read(ctx, driver.View{Incarnation: v.Incarnation, At: &r})
		if err != nil {
			return nil, err
		}
		defer origin.Close()
	}
	originalMarker, err := getRecord(ctx, origin, MarkerID, "migration")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(marker.Body, originalMarker.Body) {
		return nil, fmt.Errorf("cutover marker differs from archived revision")
	}
	// Verify the independent history receipt before trusting any marker pins.
	rows, err := origin.Changesets(ctx, &driver.Cursor{Incarnation: v.Incarnation, Revision: model.Natural64(seal.Revision - 1), Index: model.Natural64(0)}, 1)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0].Kind != model.ChangesetMigration || rows[0].Incarnation != v.Incarnation ||
		rows[0].Revision != r || !rows[0].Branch.IsZero() || !slices.Equal(rows[0].Chain, receiptChain(marker.Body)) ||
		!slices.ContainsFunc(rows[0].Changes, func(c model.ChangeRecord) bool {
			return c.Op == model.OpCreate && c.Ref.Branch.IsZero() && c.Ref.ID == MarkerID && c.FromRevision.IsZero()
		}) {
		return nil, fmt.Errorf("cutover marker differs from independent migration changeset receipt")
	}
	mapping, err := getRecord(ctx, reader, MappingID, "migration")
	if err != nil {
		return nil, err
	}
	if mapping.Revision.String() != r.String() {
		return nil, fmt.Errorf("sealed mapping revised after cutover")
	}
	target, err := getRecord(ctx, origin, seal.Pins.SourceOntologyID, "ontology")
	if err != nil {
		return nil, err
	}
	if target.Revision.String() != r.String() || bytesHash(target.Body) != seal.TargetOntologyDigest {
		return nil, fmt.Errorf("cutover ontology absent at publication")
	}
	body, err := ontology.DecodeSource(target.Body)
	if err != nil {
		return nil, err
	}
	snapshot, problems := body.Candidate(r)
	if len(problems) != 0 || snapshot.Digest() != seal.Pins.OntologyDigest {
		return nil, fmt.Errorf("archived ontology commitment mismatch")
	}
	var edgeBodies [][]byte
	err = eachRecord(ctx, origin, "edge", func(row driver.Record) error {
		e, err := recordimage.DecodeEdge(row.Body)
		if err != nil {
			return err
		}
		if row.Revision.String() != model.Natural64(e.Revision).String() {
			return fmt.Errorf("edge revision differs from storage")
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
	return readBindings(ctx, reader, snapshot, replay, nil)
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
	replay, err := openStore(ctx, store, reader)
	if err != nil {
		return nil, nil, nil, err
	}
	v := reader.Snapshot()
	head := driver.CoreSnapshotExpectation{StoreID: driver.StoreID(replay.seal.Pins.StoreID), Incarnation: v.Incarnation, Head: *v.At}
	if err := provider.VerifySnapshot(reader, head); err != nil {
		return nil, nil, nil, err
	}
	binding := provider.PlanDigest
	if binding == "" {
		binding = provider.Namespace.Key
	}
	for _, pin := range replay.seal.Pins.Providers {
		if pin.Binding != binding || pin.Namespace != provider.Namespace.Key || pin.Generation > provider.Namespace.Expected || pin.OriginDigest != provider.OriginSHA256 ||
			(pin.Generation == provider.Namespace.Expected && pin.CheckpointDigest != provider.CheckpointSHA256) {
			return nil, nil, nil, fmt.Errorf("provider inventory lineage differs from cutover")
		}
	}
	members, targets, err := readBindings(ctx, reader, snapshot, replay, &provider)
	if err != nil {
		return nil, nil, nil, err
	}
	return members, targets, replay.targetWorkflows(), nil
}

func readBindings(ctx context.Context, reader driver.Reader, snapshot ontology.Snapshot, replay *Replay, provider *workflow.ScopeCheckpointInventory) (map[string]string, map[string]string, error) {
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
	nodes := []scopeclosure.Node{}
	nodeTypes := map[string]string{}
	err = eachRecord(ctx, reader, "bead", func(row driver.Record) error {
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
	err = eachRecord(ctx, reader, "edge", func(row driver.Record) error {
		e, err := recordimage.DecodeEdge(row.Body)
		if err != nil {
			return err
		}
		if model.Natural64(e.Revision).String() != row.Revision.String() {
			return fmt.Errorf("edge revision differs from current storage")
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
	return scopeclosure.ResolveOverlaysWithStatus(ctx, snapshot, binding, nodes, edges, scopeclosure.DefaultLimits(), resolveStatus)
}

func (r *Replay) targetWorkflows() map[string]string {
	bound := make(map[string]string, len(r.bindings))
	for name, ref := range r.bindings {
		bound[ref.ID] = name
	}
	return bound
}
