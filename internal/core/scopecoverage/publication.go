// Package scopecoverage publishes and verifies the durable evidence behind a
// protected ontology edit. Core records, provider inventory and the compiled
// relation definitions must all describe the same generation.
package scopecoverage

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ReadyNode carries detached order and eligibility inputs from the same
// ordinary record inventory used to build the property index.
type ReadyNode struct {
	ID, Type string
	Order    ontology.ReadyTuple
	Dynamic  bool
}

type Input struct {
	Metadata                          *checkpointmeta.Contract
	Base                              driver.CoreSnapshotExpectation
	Source                            driver.Record
	Snapshot                          ontology.Snapshot
	Nodes                             []scopeclosure.Node
	ReadyNodes                        []ReadyNode
	Edges                             []scopeclosure.Edge
	Sources                           []driver.EdgePropertySource
	ProviderGenerations               map[string]uint64
	WorkflowNamespace, ProviderDigest string
}

type Certificate struct {
	PublicationDigest                                                 string                   `json:"-"` // set only after independent epoch verification
	Metadata                                                          *checkpointmeta.Contract `json:"metadata,omitempty"`
	MigrationRevision                                                 model.Revision           `json:"migrationRevision,omitempty"`
	Version                                                           string
	Source                                                            model.Ref
	Revision                                                          model.Revision
	StoreID                                                           driver.StoreID
	Incarnation                                                       string
	OntologyDigest, SourceDigest, DefinitionsDigest, ProjectionDigest string
	WorkflowNamespace, ProviderDigest                                 string
	ProviderGenerations                                               map[string]uint64
	ClosureDigests                                                    map[string]string
	ReadyProjectionDigest                                             string `json:"readyProjectionDigest,omitempty"`
}

type Publication struct {
	cert       Certificate
	properties driver.EdgePropertyBuild
	rows       []driver.DerivedRow
}

func digest(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func validHash(hash string) bool {
	raw, err := hex.DecodeString(hash)
	return err == nil && len(raw) == sha256.Size && hash == hex.EncodeToString(raw)
}

func rowKey(source model.Ref, rev model.Revision, kind, overlay string) string {
	key, _ := digest([]string{source.ID, source.Branch.String(), rev.String(), overlay})
	return "coverage/v1/" + kind + "/" + key
}
func protectedRef(ref model.Ref) bool {
	return ref.IsID() && ref.Validate() == nil && ref.Branch.IsZero() && (ref.ID == "ontology" || strings.HasPrefix(ref.ID, "ontology/"))
}
func keyLock(key string) driver.LockKey {
	return driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedOntology, Key: key}}
}

func indexes(doc ontology.Document) (map[string][]ontology.EdgePropertyIndex, map[string]map[string][]ontology.EdgePropertyIndex) {
	kinds := map[string][]ontology.EdgePropertyIndex{}
	relations := map[string]map[string][]ontology.EdgePropertyIndex{}
	for k, v := range doc.EdgeKinds {
		if !v.Archived && len(v.Indexes) > 0 {
			kinds[k] = ontology.CloneEdgeIndexes(v.Indexes)
		}
	}
	for r, v := range doc.ScopeRelations {
		if !v.Archived && len(v.Indexes) > 0 {
			relations[r] = map[string][]ontology.EdgePropertyIndex{v.EdgeKind: ontology.CloneEdgeIndexes(v.Indexes)}
		}
	}
	return kinds, relations
}

func Build(in Input) (*Publication, error) { return BuildContext(context.Background(), in) }
func BuildContext(ctx context.Context, in Input) (*Publication, error) {
	n, err := in.Base.Head.Uint64()
	if err != nil || n == ^uint64(0) || model.Natural64(n+1) != in.Source.Revision || in.Base.StoreID == "" || in.Base.Incarnation == "" ||
		in.Source.Kind != "ontology" || !protectedRef(in.Source.Ref) || !validHash(in.ProviderDigest) || in.ProviderGenerations == nil {
		return nil, driver.ErrUnsupported
	}
	generation, ok := in.ProviderGenerations[in.WorkflowNamespace]
	if !ok {
		return nil, driver.ErrUnsupported
	}
	source, err := ontology.DecodeSource(in.Source.Body)
	if err != nil {
		return nil, err
	}
	snapshot, issues := source.Candidate(in.Source.Revision)
	if len(issues) != 0 || snapshot.Digest() != in.Snapshot.Digest() || snapshot.MigrationRevision() != in.Snapshot.MigrationRevision() {
		return nil, driver.ErrUnsupported
	}
	catalog := driver.EdgePropertyCatalog{
		Overlays:         map[string]map[string][]ontology.EdgePropertyIndex{},
		RelationOverlays: map[string]map[string]map[string][]ontology.EdgePropertyIndex{},
	}
	projects := append([]string{""}, slices.Sorted(maps.Keys(source.Overlays))...)
	nodes := slices.Clone(in.Nodes)
	partitions := map[string]string{}
	for i := range nodes {
		overlay := nodes[i].SourceOverlay
		if _, ok := source.Overlays[overlay]; !ok {
			overlay = ""
		}
		nodes[i].SourceOverlay = overlay
		partitions[nodes[i].ID] = overlay
	}
	byOverlay := map[string][]scopeclosure.Edge{}
	for _, edge := range in.Edges {
		if edge.Relation == "" {
			continue
		}
		overlay, ok := partitions[edge.Source]
		if !ok && !edge.Archived {
			return nil, scopeclosure.ErrInvalid
		}
		byOverlay[overlay] = append(byOverlay[overlay], edge)
	}
	cert := Certificate{MigrationRevision: snapshot.MigrationRevision(), Version: "plug/scope-coverage/1", StoreID: in.Base.StoreID, Incarnation: in.Base.Incarnation, Source: in.Source.Ref,
		Revision: in.Source.Revision, SourceDigest: driver.EdgePropertyBodyDigest(in.Source.Body), OntologyDigest: snapshot.Digest(), WorkflowNamespace: in.WorkflowNamespace,
		ProviderDigest: in.ProviderDigest, ProviderGenerations: maps.Clone(in.ProviderGenerations), Metadata: in.Metadata.Clone(), ClosureDigests: map[string]string{}}
	p := new(Publication)
	var ready []driver.ScopeReadyProjection
	for _, project := range projects {
		kinds, rels := indexes(snapshot.Effective(project).Document())
		if project == "" {
			catalog.Base, catalog.Relations = kinds, rels
		} else {
			catalog.Overlays[project], catalog.RelationOverlays[project] = kinds, rels
		}
		binding := scopeclosure.Binding{StoreID: string(in.Base.StoreID), Incarnation: in.Base.Incarnation, Revision: in.Source.Revision, OntologyRevision: in.Source.Revision, Overlay: project, WorkflowGeneration: generation}
		image, err := scopeclosure.BuildContext(ctx, snapshot, binding, nodes, byOverlay[project], scopeclosure.PublicationLimits())
		if err != nil {
			return nil, err
		}
		if len(in.ReadyNodes) != 0 {
			ready = append(ready, projectReadyScopes(snapshot.Effective(project), image, byOverlay[project], in.ReadyNodes)...)
		}
		cert.ClosureDigests[project], err = image.Digest()
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(image)
		if err != nil {
			return nil, err
		}
		p.rows = append(p.rows, driver.DerivedRow{Key: rowKey(in.Source.Ref, in.Source.Revision, "closure", project), Value: raw})
	}
	build := driver.EdgePropertyBuild{Base: in.Base, OntologyDigest: snapshot.Digest(), Catalog: catalog, Sources: in.Sources, ScopeReady: ready, ProviderGenerations: in.ProviderGenerations, Metadata: in.Metadata}
	p.properties, err = build.Clone()
	if err != nil {
		return nil, err
	}
	cert.DefinitionsDigest, err = catalog.Digest()
	if err != nil {
		return nil, err
	}
	cert.ProjectionDigest, err = digest(p.properties.Sources)
	if err != nil {
		return nil, err
	}
	if len(ready) != 0 {
		cert.ReadyProjectionDigest, err = digest(ready)
		if err != nil {
			return nil, err
		}
	}
	p.cert = cert
	raw, err := json.Marshal(cert)
	if err != nil {
		return nil, err
	}
	p.properties.PublicationDigest = certificateHash(raw)
	p.rows = append(p.rows, driver.DerivedRow{Key: rowKey(in.Source.Ref, in.Source.Revision, "certificate", ""), Value: raw})
	return p, nil
}

func certificateHash(raw []byte) string        { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func (p *Publication) Digest() (string, error) { return p.properties.PublicationDigest, nil }
func (p *Publication) Locks() []driver.LockKey {
	keys := []driver.LockKey{driver.GraphBlockingSentinelLock, driver.OntologySentinelLock}
	for _, row := range p.rows {
		keys = append(keys, keyLock(row.Key))
	}
	return keys
}

// CheckTarget binds host-generated evidence to the requested final source.
func (p *Publication) CheckTarget(base model.Revision, source model.Ref, body []byte, digest string) error {
	if p.properties.Base.Head != base || !protectedRef(source) || source.ID != p.cert.Source.ID || p.cert.OntologyDigest != digest || driver.EdgePropertyBodyDigest(body) != p.cert.SourceDigest {
		return scopeclosure.ErrCoverage
	}
	return nil
}

// Fence also protects no-op receipts, which publish no replacement image.
func (p *Publication) Fence(ctx context.Context, tx driver.WriteTx) error {
	fence, ok := tx.(driver.CheckpointInventoryGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	sources := driver.CheckpointSources{Contributors: p.cert.ProviderGenerations, Metadata: p.cert.Metadata}
	return fence.ExpectCheckpointInventory(ctx, sources.Complete())
}

// Stage requires the caller's canonical update locks and allocated Head. Any
// staging failure aborts the encompassing transaction, including the source.
func (p *Publication) Stage(ctx context.Context, tx driver.WriteTx) error {
	writer, ok := tx.(driver.EdgePropertyIndexWriter)
	if !ok {
		return driver.ErrUnsupported
	}
	if err := p.Fence(ctx, tx); err != nil {
		return err
	}
	rows, err := tx.Get(ctx, []model.Ref{p.cert.Source})
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0].Kind != "ontology" || !protectedRef(rows[0].Ref) || rows[0].Ref.ID != p.cert.Source.ID || driver.EdgePropertyBodyDigest(rows[0].Body) != p.cert.SourceDigest {
		return scopeclosure.ErrCoverage
	}
	if err := writer.StageEdgePropertyIndex(ctx, p.properties); err != nil {
		return err
	}
	return tx.PutDerived(ctx, driver.DerivedOntology, nil, p.rows)
}

type Reader interface {
	Snapshot() driver.View
	Observe(context.Context, []driver.LockKey) ([]driver.LockState, error)
}

func readRow(ctx context.Context, r Reader, key string, rev model.Revision) ([]byte, error) {
	states, err := r.Observe(ctx, []driver.LockKey{keyLock(key)})
	if err != nil {
		return nil, err
	}
	if len(states) != 1 || !states[0].Present || states[0].Revision != rev || states[0].Key.Derived == nil || *states[0].Key.Derived != (driver.DerivedRowKey{Table: driver.DerivedOntology, Key: key}) ||
		states[0].Derived == nil || states[0].Derived.Key != key {
		return nil, scopeclosure.ErrCoverage
	}
	return states[0].Derived.Value, nil
}

func readCertificate(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot) (Certificate, string, error) {
	var cert Certificate
	view := r.Snapshot()
	if view.At == nil || source.Kind != "ontology" || !protectedRef(source.Ref) {
		return cert, "", scopeclosure.ErrCoverage
	}
	data, err := readRow(ctx, r, rowKey(source.Ref, source.Revision, "certificate", ""), source.Revision)
	if err != nil {
		return cert, "", err
	}
	err = json.Unmarshal(data, &cert)
	if err != nil || cert.Version != "plug/scope-coverage/1" || (!cert.Source.IsID() || cert.Source.ID != source.Ref.ID || cert.Source.Branch.String() != source.Ref.Branch.String()) || cert.SourceDigest != driver.EdgePropertyBodyDigest(source.Body) || cert.Revision != source.Revision ||
		cert.MigrationRevision != compiled.MigrationRevision() || cert.OntologyDigest != compiled.Digest() || cert.StoreID == "" || cert.Incarnation != view.Incarnation || !validHash(cert.ProviderDigest) || !validHash(cert.ProjectionDigest) {
		return Certificate{}, "", scopeclosure.ErrCoverage
	}
	if _, ok := cert.ProviderGenerations[cert.WorkflowNamespace]; !ok {
		return Certificate{}, "", scopeclosure.ErrCoverage
	}
	return cert, certificateHash(data), nil
}
func Read(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot) (Certificate, error) {
	index, ok := r.(interface {
		EdgePropertyCoverage(context.Context, string) (driver.EdgePropertyCertificate, error)
	})
	if !ok {
		return Certificate{}, driver.ErrUnsupported
	}
	return verifiedCertificate(ctx, r, source, compiled, index.EdgePropertyCoverage)
}

// VerifyDefinitions checks the current source bytes, published images and
// provider generations for policy that does not use graph membership. Relation
// queries continue to require Read or ReadClosure at their own revision.
func VerifyDefinitions(ctx context.Context, r Reader, source driver.Record, snapshot ontology.Snapshot) error {
	index, ok := r.(driver.EdgePropertyDefinitionReader)
	if !ok {
		return driver.ErrUnsupported
	}
	cert, err := verifiedCertificate(ctx, r, source, snapshot, index.EdgePropertyDefinitions)
	if err != nil {
		return err
	}
	return verifyImages(ctx, r, source, cert)
}

func verifiedCertificate(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot, evidenceAt func(context.Context, string) (driver.EdgePropertyCertificate, error)) (Certificate, error) {
	cert, hash, err := readCertificate(ctx, r, source, compiled)
	if err != nil {
		return Certificate{}, err
	}
	view := r.Snapshot()
	evidence, err := evidenceAt(ctx, compiled.Digest())
	if err != nil {
		return Certificate{}, err
	}
	if !matchesEpoch(evidence, cert, hash, *view.At) {
		return Certificate{}, scopeclosure.ErrCoverage
	}
	cert.PublicationDigest = hash
	return cert, nil
}

// The opaque digest commits every byte of the independent certificate. The
// typed fields additionally bind a reader to the exact installed store epoch.
func matchesEpoch(evidence driver.EdgePropertyCertificate, cert Certificate, hash string, at model.Revision) bool {
	return evidence.PublicationDigest == hash && validHash(hash) && evidence.StoreID == cert.StoreID && evidence.Incarnation == cert.Incarnation && evidence.Revision == at &&
		evidence.Generation == cert.Revision && evidence.DefinitionsDigest == cert.DefinitionsDigest && evidence.OntologyDigest == cert.OntologyDigest &&
		maps.Equal(evidence.ProviderGenerations, cert.ProviderGenerations) && evidence.Metadata.Equal(cert.Metadata)
}

// ClosureCovers reports the materialized graph interval after installation
// has been authenticated. Slice 3 publishes an exact graph revision. A
// property index may remain readable beyond this closure's interval.
func ClosureCovers(view driver.View, revision model.Revision) bool {
	return view.At != nil && *view.At == revision
}

func ReadClosure(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot, overlay string) (scopeclosure.Image, error) {
	var image scopeclosure.Image
	cert, err := Read(ctx, r, source, compiled)
	if err != nil {
		return image, err
	}
	if !ClosureCovers(r.Snapshot(), cert.Revision) {
		return image, scopeclosure.ErrCoverage
	}
	return verifyImage(ctx, r, source, cert, compiled.EffectiveOverlay(overlay), true)
}

// ReadClosureBounded applies the request's scope budget while authenticating
// the stored closure image, before its rows are materialized for traversal.
func ReadClosureBounded(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot, overlay, relation, ancestor string, limits scopeclosure.Limits) (scopeclosure.Image, error) {
	var image scopeclosure.Image
	cert, err := Read(ctx, r, source, compiled)
	if err != nil {
		return image, err
	}
	if !ClosureCovers(r.Snapshot(), cert.Revision) {
		return image, scopeclosure.ErrCoverage
	}
	return verifyImageBounded(ctx, r, source, cert, compiled.EffectiveOverlay(overlay), relation, ancestor, limits)
}

// VerifyInstallation checks every persisted image against the independently
// published certificate. The source may remain current across subsequent graph
// revisions; callers selecting membership always use ReadClosure's exact view.
func VerifyInstallation(ctx context.Context, r Reader, source driver.Record, snapshot ontology.Snapshot) error {
	cert, err := Read(ctx, r, source, snapshot)
	if err != nil {
		return err
	}
	return verifyImages(ctx, r, source, cert)
}

// VerifyForRebuild authenticates the original installation independently of
// current index availability. Only a fresh, complete protected builder may
// use it to re-establish invalidated coverage. It grants no read authority.
func VerifyForRebuild(ctx context.Context, r Reader, storeID driver.StoreID, source driver.Record, snapshot ontology.Snapshot) error {
	cert, err := installedCertificate(ctx, r, storeID, source, snapshot)
	if err != nil {
		return err
	}
	return verifyImages(ctx, r, source, cert)
}

// VerifyFieldDefinitions authenticates only the authored contract of the
// installed source. No graph, provider value or membership is inferred.
func VerifyFieldDefinitions(ctx context.Context, r Reader, storeID driver.StoreID, source driver.Record, snapshot ontology.Snapshot) error {
	_, err := installedCertificate(ctx, r, storeID, source, snapshot)
	return err
}

func installedCertificate(ctx context.Context, r Reader, storeID driver.StoreID, source driver.Record, snapshot ontology.Snapshot) (Certificate, error) {
	cert, hash, err := readCertificate(ctx, r, source, snapshot)
	if err != nil {
		return Certificate{}, err
	}
	if cert.StoreID != storeID {
		return Certificate{}, scopeclosure.ErrCoverage
	}
	installed, ok := r.(driver.EdgePropertyInstallReader)
	if !ok {
		return Certificate{}, driver.ErrUnsupported
	}
	evidence, err := installed.EdgePropertyInstallation(ctx, snapshot.Digest(), source.Revision)
	if err != nil {
		return Certificate{}, err
	}
	if !matchesEpoch(evidence, cert, hash, *r.Snapshot().At) {
		return Certificate{}, scopeclosure.ErrCoverage
	}
	return cert, nil
}
func verifyImages(ctx context.Context, r Reader, source driver.Record, cert Certificate) error {
	authored, err := ontology.DecodeSource(source.Body)
	if err != nil {
		return err
	}
	if len(cert.ClosureDigests) != 1+len(authored.Overlays) {
		return scopeclosure.ErrCoverage
	}
	for _, project := range append([]string{""}, slices.Sorted(maps.Keys(authored.Overlays))...) {
		if _, err := verifyImage(ctx, r, source, cert, project, false); err != nil {
			return err
		}
	}
	return nil
}

func verifyImage(ctx context.Context, r Reader, source driver.Record, cert Certificate, overlay string, materialize bool) (scopeclosure.Image, error) {
	var image scopeclosure.Image
	expected := cert.ClosureDigests[overlay]
	if !validHash(expected) {
		return image, scopeclosure.ErrCoverage
	}
	raw, err := readRow(ctx, r, rowKey(source.Ref, source.Revision, "closure", overlay), source.Revision)
	if err != nil {
		return image, err
	}
	binding := scopeclosure.Binding{StoreID: string(cert.StoreID), Incarnation: cert.Incarnation, Revision: cert.Revision, OntologyRevision: cert.Revision, Overlay: overlay, WorkflowGeneration: cert.ProviderGenerations[cert.WorkflowNamespace]}
	return scopeclosure.ReadStored(raw, binding, cert.OntologyDigest, expected, materialize)
}

func verifyImageBounded(ctx context.Context, r Reader, source driver.Record, cert Certificate, overlay, relation, ancestor string, limits scopeclosure.Limits) (scopeclosure.Image, error) {
	var image scopeclosure.Image
	expected := cert.ClosureDigests[overlay]
	if !validHash(expected) {
		return image, scopeclosure.ErrCoverage
	}
	raw, err := readRow(ctx, r, rowKey(source.Ref, source.Revision, "closure", overlay), source.Revision)
	if err != nil {
		return image, err
	}
	binding := scopeclosure.Binding{StoreID: string(cert.StoreID), Incarnation: cert.Incarnation, Revision: cert.Revision, OntologyRevision: cert.Revision, Overlay: overlay, WorkflowGeneration: cert.ProviderGenerations[cert.WorkflowNamespace]}
	return scopeclosure.ReadStoredBounded(raw, binding, cert.OntologyDigest, expected, relation, ancestor, limits)
}

// projectReadyScopes copies the certified closure and direct index membership
// into ordered rows. The order compares the actual compiled tuple, including
// its typed numeric precision, per-type rules and final ID tiebreak.
func projectReadyScopes(e ontology.Effective, image scopeclosure.Image, edges []scopeclosure.Edge, ready []ReadyNode) []driver.ScopeReadyProjection {
	nodes := make(map[string]ReadyNode, len(ready))
	for _, n := range ready {
		nodes[n.ID] = n
	}
	type scope struct {
		relation, target, index string
		nested                  bool
	}
	type member struct {
		id    string
		depth int
	}
	memberships := map[scope][]member{}
	indexes := map[string]ontology.EdgePropertyIndex{}
	for _, row := range image.Rows {
		k := scope{relation: row.Relation, target: row.Ancestor, nested: true}
		memberships[k] = append(memberships[k], member{row.Member, row.Depth})
	}
	for _, edge := range edges {
		if edge.Archived {
			continue
		}
		index, checked := indexes[edge.Relation]
		if !checked {
			relation, _ := e.ScopeRelation(edge.Relation)
			index, _ = ontology.ScopeMembershipIndex(relation)
			indexes[edge.Relation] = index
		}
		if index.Name == "" {
			continue
		}
		matches := true
		for path, value := range index.Predicate {
			if property, ok := strings.CutPrefix(path, "properties."); ok {
				predicate := ontology.ScopePredicate{Property: property, Equals: value}
				matches = matches && predicate.Matches(edge.Properties)
			}
		}
		if matches {
			k := scope{relation: edge.Relation, target: edge.Target, index: index.Name}
			memberships[k] = append(memberships[k], member{edge.Source, 1})
		}
	}
	var result []driver.ScopeReadyProjection
	for k, members := range memberships {
		p := driver.ScopeReadyProjection{
			ScopeReadyKey: driver.ScopeReadyKey{Overlay: image.Binding.Overlay, Relation: k.relation, Target: k.target, Index: k.index, Nested: k.nested},
			Members:       len(members),
		}
		var candidates []ReadyNode
		dynamic := false
		for _, m := range members {
			p.Depth = max(p.Depth, m.depth)
			if n, ok := nodes[m.id]; ok {
				dynamic = dynamic || n.Dynamic
				if n.Order != nil {
					candidates = append(candidates, n)
				}
			}
		}
		if dynamic {
			continue
		}
		slices.SortFunc(candidates, func(a, b ReadyNode) int {
			return cmp.Or(a.Order.Compare(b.Order), cmp.Compare(a.ID, b.ID))
		})
		for _, n := range candidates {
			p.Entries = append(p.Entries, driver.ScopeReadyEntry{ID: n.ID, Type: n.Type, DefaultExcluded: ontology.DefaultReadyTypeExcluded(n.Type)})
		}
		result = append(result, p)
	}
	slices.SortFunc(result, func(a, b driver.ScopeReadyProjection) int {
		return cmp.Or(cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.Target, b.Target), cmp.Compare(a.Index, b.Index))
	})
	return result
}
