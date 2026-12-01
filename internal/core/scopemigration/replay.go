package scopemigration

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Stage rechecks the operator's checked plan against the fresh authoritative
// archive, policy, provider generations and index roots. The caller publishes
// exactly this changeset under a single revision/lease CAS.
func Stage(plan Plan, fresh Input, cfg Config, snapshot ontology.Snapshot, appliedDigest string) (Changeset, error) {
	if appliedDigest != "" {
		return Changeset{}, fmt.Errorf("migration marker already published: %s", appliedDigest)
	}
	if len(fresh.Pins.IndexRoots) == 0 {
		return Changeset{}, fmt.Errorf("publication requires certified index roots")
	}
	digest, err := planHash(plan)
	if err != nil || digest != plan.PlanDigest {
		return Changeset{}, fmt.Errorf("migration plan content differs from its digest")
	}
	expected, err := Build(fresh, cfg, snapshot)
	if err != nil {
		return Changeset{}, err
	}
	if expected.PlanDigest != plan.PlanDigest {
		return Changeset{}, fmt.Errorf("pinned source, policy or coverage changed; rebuild required")
	}
	raw, err := json.Marshal(expected.Commitment)
	if err != nil {
		return Changeset{}, err
	}
	return Changeset{Commitment: expected.Commitment, ReceiptChain: receiptChain(raw), Changes: append(expected.Changes, Change{Kind: "migration", ID: MarkerID, After: raw})}, nil
}

// The publisher records this seal in the immutable migration changeset in
// addition to writing the marker. A later point read cannot issue a receipt.
func receiptChain(marker []byte) []string {
	return []string{Class, "plug/migration/commitment/1/" + bytesHash(marker)}
}

type Replay struct {
	seal     Commitment
	bindings map[string]NodeRef
	history  map[string][]Historical
	mapping  MappingImage
	edges    []Edge
}

// Open verifies the publication bytes against the independent archive receipt.
// At R the authenticated edge rows, including an empty set, are authoritative.
func Open(trusted Commitment, marker, mapping []byte, edgeBodies [][]byte) (*Replay, error) {
	expectedMarker, err := json.Marshal(trusted)
	if err != nil || !bytes.Equal(expectedMarker, marker) {
		return nil, fmt.Errorf("cutover marker bytes differ from receipt")
	}
	var seal Commitment
	if err := strict(marker, &seal); err != nil {
		return nil, err
	}
	x, err := valueHash(trusted)
	if err != nil {
		return nil, err
	}
	y, err := valueHash(seal)
	if err != nil || x != y || seal.Class != Class || seal.Revision != seal.Pins.Head+1 || !validDigest(seal.PlanDigest) || !validDigest(seal.SourceDigest) || !validDigest(seal.TargetOntologyDigest) || !validDigest(seal.ConfigDigest) || len(seal.Pins.IndexRoots) == 0 {
		return nil, fmt.Errorf("archive migration commitment mismatch")
	}
	if _, err := normalizedPins(seal.Pins); err != nil {
		return nil, err
	}
	if bytesHash(mapping) != seal.MappingDigest {
		return nil, fmt.Errorf("persisted mapping digest mismatch")
	}
	r := &Replay{seal: seal, bindings: map[string]NodeRef{}, history: map[string][]Historical{}}
	if err := strict(mapping, &r.mapping); err != nil {
		return nil, err
	}
	targets := map[string]bool{}
	for _, entry := range r.mapping.Bindings {
		if !named(entry.SourceName) || r.bindings[entry.SourceName].ID != "" || targets[entry.Target.ID] {
			return nil, fmt.Errorf("ambiguous archived source mapping")
		}
		r.bindings[entry.SourceName] = entry.Target
		targets[entry.Target.ID] = true
	}
	for _, h := range r.mapping.History {
		versions := r.history[h.ID]
		if !named(h.ID) || h.Revision == 0 || h.Revision > seal.Pins.Head || (h.BodyDigest != "" && !validDigest(h.BodyDigest)) || (len(versions) > 0 && h.Revision <= versions[len(versions)-1].Revision) {
			return nil, fmt.Errorf("invalid archive version interval")
		}
		r.history[h.ID] = append(versions, h)
	}
	for _, raw := range edgeBodies {
		e, err := recordimage.DecodeEdge(raw)
		if err != nil {
			return nil, err
		}
		canonical, err := json.Marshal(e)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, fmt.Errorf("cutover edge bytes differ from published encoding")
		}
		if e.Revision != seal.Revision || e.Archived || e.Relation != r.mapping.Relation || e.Kind != r.mapping.EdgeKind || r.bindings[e.SourceName] != e.Target {
			return nil, fmt.Errorf("invalid cutover edge")
		}
		r.edges = append(r.edges, e)
	}
	slices.SortFunc(r.edges, func(a, b Edge) int { return cmp.Compare(a.Source.ID, b.Source.ID) })
	digest, err := valueHash(r.edges)
	if err != nil || digest != seal.EdgesDigest {
		return nil, fmt.Errorf("cutover edge coverage mismatch")
	}
	return r, nil
}

// EdgeSnapshot supplies the complete edge result from an authoritative read at
// the requested later revision. The caller owns the storage read and its pins.
type EdgeSnapshot struct {
	StoreID, Incarnation, PlanDigest string
	Revision                         uint64
	Source                           NodeRef
	Edges                            []Edge
}

func (r *Replay) ScopesAt(at uint64, ref NodeRef, legacyBody []byte, current *EdgeSnapshot) ([]NodeRef, error) {
	if !named(ref.Type) || !named(ref.ID) || at < r.seal.Pins.HistoryFloor {
		return nil, fmt.Errorf("unavailable node or retained revision")
	}
	if at < r.seal.Revision {
		rows := r.history[ref.ID]
		i, _ := slices.BinarySearchFunc(rows, at, func(h Historical, at uint64) int { return cmp.Compare(h.Revision, at) })
		if i == len(rows) || rows[i].Revision != at {
			i--
		}
		if i < 0 || rows[i].BodyDigest == "" {
			if len(legacyBody) > 0 {
				return nil, fmt.Errorf("unexpected legacy body for absent node")
			}
			return nil, nil
		}
		if bytesHash(legacyBody) != rows[i].BodyDigest {
			return nil, fmt.Errorf("historical body failed archive digest check")
		}
		row, err := readLegacy(ref.ID, legacyBody)
		if err != nil || row.ref != ref {
			return nil, fmt.Errorf("historical node identity mismatch")
		}
		if row.name == "" {
			return nil, nil
		}
		target, ok := r.bindings[row.name]
		if !ok {
			return nil, fmt.Errorf("historical scope mapping missing")
		}
		return []NodeRef{target}, nil
	}
	var edges []Edge
	if at == r.seal.Revision {
		i, _ := slices.BinarySearchFunc(r.edges, ref.ID, func(e Edge, id string) int { return cmp.Compare(e.Source.ID, id) })
		if i < len(r.edges) && r.edges[i].Source.ID == ref.ID {
			edges = r.edges[i : i+1]
		}
	} else {
		if current == nil || current.Revision != at || current.Source != ref || current.StoreID != r.seal.Pins.StoreID || current.Incarnation != r.seal.Pins.Incarnation || current.PlanDigest != r.seal.PlanDigest {
			return nil, fmt.Errorf("later scopes require the matching pinned edge snapshot")
		}
		edges = current.Edges
	}
	var targets []NodeRef
	seen := map[NodeRef]bool{}
	for _, e := range edges {
		if e.Source != ref || e.Revision == 0 || e.Revision > at || e.Relation != r.mapping.Relation || e.Kind != r.mapping.EdgeKind || !named(e.Target.Type) || !named(e.Target.ID) {
			return nil, fmt.Errorf("invalid membership edge at requested revision")
		}
		if !e.Archived {
			if seen[e.Target] {
				return nil, fmt.Errorf("duplicate active membership edge")
			}
			seen[e.Target] = true
			targets = append(targets, e.Target)
		}
	}
	slices.SortFunc(targets, func(a, b NodeRef) int { return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.ID, b.ID)) })
	return targets, nil
}

func (r *Replay) SourceScope(sourceName string) (NodeRef, bool) {
	scope, ok := r.bindings[sourceName]
	return scope, ok
}

// Revision identifies the authenticated publication boundary.
func (r *Replay) Revision() uint64 { return r.seal.Revision }

// VerifyPublication checks the exact cutover row supplied by the event log
// against the marker already authenticated from the pinned head.
func (r *Replay) VerifyPublication(set model.Changeset) error {
	raw, err := json.Marshal(r.seal)
	if err != nil {
		return err
	}
	marker := driver.Record{Ref: model.RefByID(MarkerID, model.Natural64(0)), Kind: "migration", Revision: model.Natural64(r.seal.Revision), Body: raw}
	return verifyPublicationReceipt(set, marker, r.seal)
}
