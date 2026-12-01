// Point policy reads authenticate the cutover mapping against the migration
// receipt and bind live graph facts to this exact graph and provider snapshot.
package scopemigration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type PolicySnapshot interface {
	scopecoverage.Reader
	Get(context.Context, []model.Ref) ([]driver.Record, error)
}

type PolicyView struct {
	*scopeclosure.Policy
	Ontology ontology.Snapshot
	reader   *scopePointReader
}

// SourceScope returns the immutable typed endpoint of a sealed source name.
// This type is the node type. Selector keys may use a different declared name.
func (v *PolicyView) SourceScope(name string) (NodeRef, bool) {
	ref, ok := v.reader.mapping.byName[name]
	return ref, ok
}

func (v *PolicyView) Source() (model.Ref, model.Revision) {
	return v.reader.source.Ref, v.reader.source.Revision
}

// SourceDocument returns the authenticated original source, including overlays
// that full-history reports must authorize individually.
func (v *PolicyView) SourceDocument() (ontology.Source, error) {
	return ontology.DecodeSource(v.reader.source.Body)
}
func (v *PolicyView) MigrationRevision() model.Revision { return v.Ontology.MigrationRevision() }
func (v *PolicyView) Inventory() map[string]uint64      { return maps.Clone(v.reader.inventory) }

// ReadyCoverage returns the certificate already authenticated by ReadyPolicyAt.
func (v *PolicyView) ReadyCoverage() scopecoverage.Certificate { return v.reader.coverage }

// ReadyTargetRecord supplies the ordinary scope record to the Ready decoder
// and seeds the point policy's node cache from the same record.
func (v *PolicyView) ReadyTargetRecord(ctx context.Context, id string) (driver.Record, error) {
	row, provider, err := v.reader.node(ctx, id)
	if err != nil || provider != nil {
		return driver.Record{}, err
	}
	_, err = v.reader.cacheScopeNode(id, row, nil)
	return row, err
}

// ReadyTarget uses the certified closure when membership and ordinary target
// activity are uniform across overlays. Publication validates active ancestors.
// Endpoint archival, activity-class changes and topology changes prevent
// storage from extending that closure to a new head.
func (v *PolicyView) ReadyTarget(ctx context.Context, scope model.ScopeSelector) (scopeclosure.Node, error) {
	cert, view := v.reader.coverage, v.reader.Snapshot()
	if view.At == nil || !cert.CoversReady() || cert.ClosureThrough != *view.At ||
		!v.SupportsReadyRefs(scope.Type, "") {
		return v.Target(ctx, scope)
	}
	if err := scope.Validate(); err != nil {
		return scopeclosure.Node{}, scopeclosure.ErrInvalid
	}
	node, err := v.reader.ScopeNode(ctx, scope.ID)
	if err != nil {
		return scopeclosure.Node{}, err
	}
	if node.Archived {
		return scopeclosure.Node{}, scopeclosure.ErrInvalid
	}
	if _, provider := v.reader.provider.Load(node.ID); provider {
		return v.Target(ctx, scope)
	}
	active := v.Ontology.Effective("").ActiveScope(scope.Type, node.Type, node.Status)
	for _, overlay := range v.Ontology.ScopeOverlays() {
		if overlay != "" && v.Ontology.Effective(overlay).ActiveScope(scope.Type, node.Type, node.Status) != active {
			return v.Target(ctx, scope)
		}
	}
	if !active {
		return scopeclosure.Node{}, scopeclosure.ErrInvalid
	}
	return node, nil
}

// SupportsReadyRefs reports whether certified Ready membership proves the
// point policy's membership predicate. Selected-governor rules can require
// another target, and divergent scope declarations or multiple relations
// can change the point decision. Such scopes retain per-resource checks.
func (v *PolicyView) SupportsReadyRefs(scopeType, requestedRelation string) bool {
	snapshot := v.Ontology
	base := snapshot.Effective("").Document()
	var relation string
	for name, declared := range base.ScopeRelations {
		if declared.Archived {
			continue
		}
		if declared.Membership.Overlay.Mode == ontology.ScopeOverlaySelected {
			return false
		}
		if slices.Contains(declared.TargetScopeTypes, scopeType) {
			if relation != "" {
				return false
			}
			relation = name
		}
	}
	if relation == "" || requestedRelation != "" && requestedRelation != relation {
		return false
	}
	for _, overlay := range snapshot.ScopeOverlays() {
		if overlay == "" {
			continue
		}
		doc := snapshot.Effective(overlay).Document()
		if !reflect.DeepEqual(doc.ScopeRelations, base.ScopeRelations) || !reflect.DeepEqual(doc.ScopeTypes, base.ScopeTypes) {
			return false
		}
	}
	return true
}

// Contains proves direct or declared nested membership at the pinned revision.
func (v *PolicyView) Contains(ctx context.Context, scope model.ScopeSelector, id string) (bool, error) {
	_, err := v.Member(ctx, id, &scope)
	if errors.Is(err, scopeclosure.ErrNotMember) || errors.Is(err, ErrNodeAbsent) || errors.Is(err, driver.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Members discovers candidates from the certified incoming edge index. Each
// candidate is admitted by the same direct/nested point policy as writes.
func (v *PolicyView) Members(ctx context.Context, scope model.ScopeSelector) (map[string]scopeclosure.MemberPolicy, error) {
	if _, err := v.Target(ctx, scope); err != nil {
		return nil, err
	}
	limits := scopeclosure.DefaultLimits()
	targets := []string{scope.ID}
	seen := map[string]bool{scope.ID: true}
	members := make(map[string]scopeclosure.MemberPolicy)
	work := limits.MaxWork
	for i := 0; i < len(targets); i++ {
		incoming, err := v.reader.edgeGroup(ctx, driver.ScopeIncomingAnchors, targets[i], work)
		if err != nil {
			return nil, err
		}
		work -= len(incoming)
		for _, edge := range incoming {
			id := edge.Source.ID
			if edge.Relation == "" || seen[id] {
				continue
			}
			if len(targets) >= limits.MaxRows {
				return nil, scopeclosure.ErrBudget
			}
			seen[id] = true
			targets = append(targets, id)
			member, err := v.Member(ctx, id, &scope)
			if errors.Is(err, scopeclosure.ErrNotMember) {
				continue
			}
			if err != nil {
				return nil, err
			}
			members[id] = member
		}
	}
	return members, ctx.Err()
}

func (v *PolicyView) NodeType(ctx context.Context, id string) (string, error) {
	n, err := v.reader.ScopeNode(ctx, id)
	return n.Type, err
}

type mappingNames struct {
	byName map[string]NodeRef
	byID   map[string]string
}

// One entry, content addressed. Only the immutable name mapping is reusable.
// Every read still verifies the current marker, mapping bytes and receipt.
var namesCache struct {
	sync.Mutex
	digest string
	names  mappingNames
}

func sealedNames(raw []byte, digest string) (mappingNames, error) {
	if bytesHash(raw) != digest {
		return mappingNames{}, scopeclosure.ErrCoverage
	}
	namesCache.Lock()
	defer namesCache.Unlock()
	if namesCache.digest == digest {
		return namesCache.names, nil
	}
	var mapping MappingImage
	if err := strict(raw, &mapping); err != nil {
		return mappingNames{}, err
	}
	names := mappingNames{byName: map[string]NodeRef{}, byID: map[string]string{}}
	for _, b := range mapping.Bindings {
		if !named(b.SourceName) || !named(b.Target.Type) || !named(b.Target.ID) || names.byName[b.SourceName].ID != "" || names.byID[b.Target.ID] != "" {
			return mappingNames{}, scopeclosure.ErrCoverage
		}
		names.byName[b.SourceName] = b.Target
		names.byID[b.Target.ID] = b.SourceName
	}
	namesCache.digest, namesCache.names = digest, names
	return names, nil
}

type scopePointReader struct {
	PolicySnapshot
	index interface {
		driver.EdgePropertyDefinitionReader
		LookupEdgeProperty(context.Context, driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error)
	}
	binding    scopeclosure.Binding
	digest     string
	source     driver.Record
	coverage   scopecoverage.Certificate
	mapping    mappingNames
	inventory  map[string]uint64
	coverageAt func(context.Context, string) (driver.EdgePropertyCertificate, error)
	provider   sync.Map
	nodes      sync.Map
}

func (r *scopePointReader) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	cert, err := r.coverageAt(ctx, digest)
	if err == nil {
		if cert.ObservedInventory == nil {
			return cert, scopeclosure.ErrCoverage
		}
		r.inventory = maps.Clone(cert.ObservedInventory)
	}
	return cert, err
}
func (r *scopePointReader) ScopeBinding() (scopeclosure.Binding, string) { return r.binding, r.digest }

// A Plug process serves one ledger. Retain only the most recently used store's
// immutable cutover verifier. A reopened store must authenticate the original
// receipt and spelling inventory anew, even if its configured ledger ID is unchanged.
type policyLedger struct {
	store driver.Store
	epoch *IdentityVerifier
}

var lastPolicyLedger atomic.Pointer[policyLedger]

func verifierFor(store driver.Store) *IdentityVerifier {
	if store == nil || reflect.TypeOf(store).Kind() != reflect.Pointer {
		return NewIdentityVerifier(store)
	}
	if cached := lastPolicyLedger.Load(); cached != nil && cached.store == store {
		return cached.epoch
	}
	v := NewIdentityVerifier(store)
	lastPolicyLedger.Store(&policyLedger{store, v})
	return v
}

// PolicyAt returns nil for an unmarked snapshot. A present marker makes
// every missing, stale or foreign fact an error. No legacy body.project
// fallback participates. The Writer's snapshot adapter guards both the group
// lookup and complete provider inventory even when a lookup is empty.
func PolicyAt(ctx context.Context, store driver.Store, r PolicySnapshot) (*PolicyView, error) {
	return verifierFor(store).policyAt(ctx, r, false)
}

// ReadyPolicyAt uses the lease's authenticated epoch verifier and requires the
// same relation coverage as the Ready projection. The policy and projection
// consume one protected source and one certificate from the pinned reader.
func (v *IdentityVerifier) ReadyPolicyAt(ctx context.Context, r PolicySnapshot) (*PolicyView, error) {
	return v.policyAt(ctx, r, true)
}

func (v *IdentityVerifier) policyAt(ctx context.Context, r PolicySnapshot, ready bool) (*PolicyView, error) {
	seal, err := v.Epoch(ctx, r)
	if err != nil || seal == nil {
		return nil, err
	}
	view := r.Snapshot()
	rev := model.Natural64(seal.Revision)
	rows, err := r.Get(ctx, []model.Ref{{ID: MappingID}, {ID: seal.Pins.SourceOntologyID}})
	if err != nil {
		return nil, err
	}
	if len(rows) != 2 {
		return nil, scopeclosure.ErrCoverage
	}
	var mapping, source driver.Record
	for _, row := range rows {
		switch {
		case rowIs(row, MappingID, "migration"):
			mapping = row
		case rowIs(row, seal.Pins.SourceOntologyID, "ontology"):
			source = row
		}
	}
	if mapping.Revision != rev || source.Kind == "" {
		return nil, scopeclosure.ErrCoverage
	}
	names, err := sealedNames(mapping.Body, seal.MappingDigest)
	if err != nil {
		return nil, err
	}
	doc, err := ontology.DecodeSource(source.Body)
	if err != nil {
		return nil, err
	}
	compiled, problems := doc.Candidate(source.Revision)
	if len(problems) != 0 || compiled.MigrationRevision() != rev {
		return nil, scopeclosure.ErrCoverage
	}
	if ready && doc.CoverageRevision != nil && *doc.CoverageRevision != source.Revision {
		return nil, driver.ErrUnsupported
	}
	p := &scopePointReader{PolicySnapshot: r, source: source, mapping: names, digest: compiled.Digest()}
	var ok bool
	p.index, ok = r.(interface {
		driver.EdgePropertyDefinitionReader
		LookupEdgeProperty(context.Context, driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error)
	})
	if !ok {
		return nil, driver.ErrUnsupported
	}
	p.coverageAt = p.index.EdgePropertyDefinitions
	if ready {
		coverage, ok := r.(driver.EdgePropertyIndexReader)
		if !ok {
			return nil, driver.ErrUnsupported
		}
		p.coverageAt = coverage.EdgePropertyCoverage
	}
	cert, err := scopecoverage.Read(ctx, p, source, compiled)
	if err != nil {
		return nil, err
	}
	if string(cert.StoreID) != seal.Pins.StoreID || cert.Incarnation != view.Incarnation {
		return nil, scopeclosure.ErrCoverage
	}
	p.coverage = cert
	p.binding = scopeclosure.Binding{StoreID: string(cert.StoreID), Incarnation: cert.Incarnation, Revision: *view.At, OntologyRevision: source.Revision, WorkflowGeneration: cert.ProviderGenerations[cert.WorkflowNamespace]}
	policy, err := scopeclosure.NewPolicy(compiled, p.binding, p, scopeclosure.DefaultLimits())
	if err != nil {
		return nil, err
	}
	return &PolicyView{Policy: policy, Ontology: compiled, reader: p}, nil
}

func rowIs(row driver.Record, id, kind string) bool {
	return row.Kind == kind && row.Ref.ID == id && row.Ref.IsID() && row.Ref.Branch.IsZero() && row.Revision.Validate() == nil && !row.Revision.IsZero()
}

func (r *scopePointReader) points(ctx context.Context, kind driver.ScopePointKind, id string, limit int) ([]driver.EdgePropertyMatch, error) {
	ref := model.Ref{ID: id}
	if !named(id) || limit < 0 {
		return nil, scopeclosure.ErrInvalid
	}
	rows, more, err := r.index.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{ScopePoint: kind, OntologyDigest: r.digest, Source: &ref, Limit: min(limit, driver.SourceLinkMaxLimit)})
	if err != nil {
		return nil, err
	}
	if more || len(rows) > limit {
		return nil, scopeclosure.ErrBudget
	}
	for _, row := range rows {
		if row.Source.ID != id || !row.Source.IsID() || !row.Source.Branch.IsZero() || !row.Target.IsID() || !row.Target.Branch.IsZero() {
			return nil, scopeclosure.ErrCoverage
		}
	}
	return rows, nil
}

// ErrNodeAbsent means that neither a physical record nor a certified provider
// endpoint exists. Other invalid endpoint combinations cannot establish retirement.
var ErrNodeAbsent = fmt.Errorf("%w: node is absent", scopeclosure.ErrInvalid)

func (r *scopePointReader) node(ctx context.Context, id string) (driver.Record, *driver.ScopeProviderNode, error) {
	rows, err := r.Get(ctx, []model.Ref{{ID: id}})
	if err != nil {
		return driver.Record{}, nil, err
	}
	points, err := r.points(ctx, driver.ScopeProviderEndpoint, id, 1)
	if err != nil {
		return driver.Record{}, nil, err
	}
	if len(rows) == 0 && len(points) == 0 {
		return driver.Record{}, nil, ErrNodeAbsent
	}
	if len(rows) == 1 && len(points) == 0 && rowIs(rows[0], id, "bead") {
		return rows[0], nil, nil
	}
	if len(rows) != 0 || len(points) != 1 {
		return driver.Record{}, nil, scopeclosure.ErrInvalid
	}
	n, err := scopecoverage.ProviderNode(ctx, r, r.coverage, id, points[0].Target.ID)
	return driver.Record{}, &n, err
}
func (r *scopePointReader) ScopeNode(ctx context.Context, id string) (scopeclosure.Node, error) {
	if err := ctx.Err(); err != nil {
		return scopeclosure.Node{}, err
	}
	if cached, ok := r.nodes.Load(id); ok {
		return cached.(scopeclosure.Node), nil
	}
	row, provider, err := r.node(ctx, id)
	if err != nil {
		return scopeclosure.Node{}, err
	}
	return r.cacheScopeNode(id, row, provider)
}

func (r *scopePointReader) cacheScopeNode(id string, row driver.Record, provider *driver.ScopeProviderNode) (scopeclosure.Node, error) {
	var n scopeclosure.Node
	var err error
	if provider == nil {
		n, err = scopeprojection.MigratedEndpoint(row)
	} else {
		r.provider.Store(id, provider.Partition)
		n = scopeclosure.Node{ID: id, Type: provider.Type, Status: provider.Status, Revision: r.binding.Revision}
	}
	n.Overlay = r.mapping.byID[id]
	if err == nil {
		r.nodes.Store(id, n)
	}
	return n, err
}
func (r *scopePointReader) ScopeStatus(n scopeclosure.Node, e ontology.Effective) (string, error) {
	if _, ok := r.provider.Load(n.ID); !ok {
		return n.Status, nil
	}
	if status, ok := scopeprojection.ProviderStatus(e, n.Type, n.Status); ok {
		return status, nil
	}
	return "", scopeclosure.ErrInvalid
}

// ProviderPartition authenticates the exact provider endpoint and its physical
// partition on the pinned generation. An ordinary node cannot supply either.
func (v *PolicyView) ProviderPartition(ctx context.Context, id string) (string, bool, error) {
	if _, err := v.reader.ScopeNode(ctx, id); err != nil {
		return "", false, err
	}
	value, ok := v.reader.provider.Load(id)
	if !ok {
		return "", false, nil
	}
	return value.(string), true, nil
}

func (v *PolicyView) CloseStatus(overlay, typ string) (string, bool) {
	return v.Ontology.Effective(overlay).LifecycleStatus(typ, ontology.Close, nil)
}

func (v *PolicyView) TargetFields(ctx context.Context, id string) (string, map[string]any, error) {
	row, p, err := v.reader.node(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if p == nil {
		doc, name, _, err := scopeprojection.MigratedDocument(row)
		return name, doc.Fields, err
	}
	d := json.NewDecoder(bytes.NewReader(p.Fields))
	d.UseNumber()
	var fields map[string]any
	if err := d.Decode(&fields); err != nil {
		return "", nil, err
	}
	return p.Name, fields, nil
}

func (v *PolicyView) IncidentEdges(ctx context.Context, id string, limit int) ([]Edge, error) {
	out, err := v.reader.edgeGroup(ctx, driver.ScopeEdgeAnchors, id, limit)
	if err != nil {
		return nil, err
	}
	in, err := v.reader.edgeGroup(ctx, driver.ScopeIncomingAnchors, id, limit-len(out))
	if err != nil {
		return nil, err
	}
	return append(out, in...), nil
}

func (r *scopePointReader) ScopeEdges(ctx context.Context, id string, limit int) ([]scopeclosure.Edge, error) {
	group, err := r.edgeGroup(ctx, driver.ScopeEdgeAnchors, id, limit)
	if err != nil {
		return nil, err
	}
	result := make([]scopeclosure.Edge, 0, len(group))
	for _, e := range group {
		result = append(result, scopeclosure.Edge{Source: id, Target: e.Target.ID, Relation: e.Relation, Kind: e.Kind, Properties: e.Properties, Revision: model.Natural64(e.Revision)})
	}
	return result, nil
}

func (r *scopePointReader) edgeGroup(ctx context.Context, kind driver.ScopePointKind, id string, limit int) ([]Edge, error) {
	group, err := r.points(ctx, kind, id, limit)
	if err != nil || len(group) == 0 {
		return nil, err
	}
	refs := make([]model.Ref, len(group))
	want := make(map[string]bool, len(group))
	for i, m := range group {
		if want[m.Target.ID] {
			return nil, scopeclosure.ErrCoverage
		}
		refs[i] = m.Target
		want[m.Target.ID] = true
	}
	rows, err := r.Get(ctx, refs)
	if err != nil {
		return nil, err
	}
	if len(rows) != len(group) {
		return nil, scopeclosure.ErrCoverage
	}
	result := make([]Edge, 0, len(group))
	for _, row := range rows {
		if !want[row.Ref.ID] || !rowIs(row, row.Ref.ID, "edge") || recordimage.IsImportedSourceEdgeID(row.Ref.ID) {
			return nil, scopeclosure.ErrCoverage
		}
		delete(want, row.Ref.ID)
		e, err := recordimage.DecodeEdge(row.Body)
		if err != nil {
			return nil, err
		}
		if (kind == driver.ScopeEdgeAnchors && e.Source.ID != id) || (kind == driver.ScopeIncomingAnchors && e.Target.ID != id) || model.Natural64(e.Revision) != row.Revision {
			return nil, scopeclosure.ErrCoverage
		}
		if e.Archived {
			continue
		}
		for _, endpoint := range []NodeRef{e.Source, e.Target} {
			n, err := r.ScopeNode(ctx, endpoint.ID)
			if err != nil {
				return nil, err
			}
			if n.Type != endpoint.Type {
				return nil, fmt.Errorf("%w: edge endpoint type changed", scopeclosure.ErrInvalid)
			}
		}
		result = append(result, e)
	}
	return result, nil
}
