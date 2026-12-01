// Package scopecoverage publishes and verifies the durable evidence behind a
// protected ontology edit. Core records, provider inventory and the compiled
// relation definitions must all describe the same generation.
package scopecoverage

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type Input struct {
	Metadata                          *checkpointmeta.Contract
	Base                              driver.CoreSnapshotExpectation
	Source                            driver.Record
	Snapshot                          ontology.Snapshot
	Nodes                             []scopeclosure.Node
	ReadyNodes                        []recordimage.ReadyInputs
	Edges                             []scopeclosure.Edge
	Sources                           []driver.EdgePropertySource
	ProviderGenerations               map[string]uint64
	WorkflowNamespace, ProviderDigest string
}

// CurrentReadyProjection binds the selected ordering and all mixed-plane
// readiness inputs. Older publications did not certify those inputs.
const CurrentReadyProjection = "plug/scope-ready/2"

type Certificate struct {
	ClosureThrough                                                    model.Revision                    `json:"-"` // observed from the storage epoch, never asserted by the source
	PublicationDigest                                                 string                            `json:"-"` // set only after independent epoch verification
	EndpointStatus                                                    *driver.ScopeEndpointStatusPolicy `json:"-"`
	SourceRevision                                                    model.Revision                    `json:"sourceRevision,omitempty"`
	Metadata                                                          *checkpointmeta.Contract          `json:"metadata,omitempty"`
	MigrationRevision                                                 model.Revision                    `json:"migrationRevision,omitempty"`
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
	ReadyProjectionContract                                           string `json:"readyProjectionContract,omitempty"`
}

type Publication struct {
	cert       Certificate
	properties driver.EdgePropertyBuild
	rows       []driver.DerivedRow
	inventory  map[string]uint64
}

func (c Certificate) CoversReady() bool {
	return c.ReadyProjectionContract == CurrentReadyProjection && validHash(c.ReadyProjectionDigest)
}

// CoversWorkflow binds membership and a separately pinned provider image to
// the same physical checkpoint, including generation zero for an empty store.
func (c Certificate) CoversWorkflow(image driver.CheckpointExpectation) bool {
	generation, found := c.ProviderGenerations[c.WorkflowNamespace]
	return found && c.StoreID != "" && c.WorkflowNamespace != "" && c.Incarnation != "" &&
		image == (driver.CheckpointExpectation{StoreID: c.StoreID, Incarnation: c.Incarnation, Key: c.WorkflowNamespace, Expected: generation})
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

func endpointStatusPolicy(snapshot ontology.Snapshot, projects []string) *driver.ScopeEndpointStatusPolicy {
	var effective []ontology.Effective
	var docs []ontology.Document
	scopes := map[string][]ontology.ScopeType{}
	for _, project := range projects {
		e := snapshot.Effective(project)
		doc := e.Document()
		effective = append(effective, e)
		docs = append(docs, doc)
		for _, name := range slices.Sorted(maps.Keys(doc.ScopeTypes)) {
			scope := doc.ScopeTypes[name]
			if !scope.Archived {
				scopes[scope.NodeType] = append(scopes[scope.NodeType], scope)
			}
		}
	}
	policy := &driver.ScopeEndpointStatusPolicy{Classes: make(map[string]map[string]string, len(scopes))}
	for typ, definitions := range scopes {
		classes := map[string]string{}
		for _, doc := range docs {
			for _, status := range doc.Workflows[doc.Types[typ].Workflow].Statuses {
				if _, known := classes[status]; known {
					continue
				}
				var class strings.Builder
				for _, e := range effective {
					for _, def := range definitions {
						if e.AdmitsScopeNode(def, typ, status) {
							class.WriteByte('1')
						} else {
							class.WriteByte('0')
						}
					}
				}
				classes[status] = class.String()
			}
		}
		policy.Classes[typ] = classes
	}
	return policy
}

func Build(in Input) (*Publication, error) { return BuildContext(context.Background(), in) }
func BuildContext(ctx context.Context, in Input) (*Publication, error) {
	return buildContext(ctx, in, nil)
}

// BuildRefresh publishes derived coverage for an existing protected source.
// The inventory fence describes the pre-image and the inputs describe the
// complete post-image. Both are checked by the encompassing graph transaction.
func BuildRefresh(ctx context.Context, in Input, inventory map[string]uint64) (*Publication, error) {
	if inventory == nil {
		return nil, driver.ErrUnsupported
	}
	return buildContext(ctx, in, inventory)
}

func buildContext(ctx context.Context, in Input, inventory map[string]uint64) (*Publication, error) {
	n, err := in.Base.Head.Uint64()
	if err != nil || n == ^uint64(0) || in.Base.StoreID == "" || in.Base.Incarnation == "" ||
		in.Source.Kind != "ontology" || !protectedRef(in.Source.Ref) || !validHash(in.ProviderDigest) || in.ProviderGenerations == nil {
		return nil, driver.ErrUnsupported
	}
	revision := model.Natural64(n + 1)
	var sourceRevision model.Revision
	if inventory != nil {
		source, err := in.Source.Revision.Uint64()
		if err != nil || source == 0 || source > n {
			return nil, driver.ErrUnsupported
		}
		sourceRevision = in.Source.Revision
	} else if revision != in.Source.Revision {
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
	catalog.EndpointStatus = endpointStatusPolicy(snapshot, projects)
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
		Revision: revision, SourceRevision: sourceRevision, SourceDigest: driver.EdgePropertyBodyDigest(in.Source.Body), OntologyDigest: snapshot.Digest(), WorkflowNamespace: in.WorkflowNamespace,
		ProviderDigest: in.ProviderDigest, ProviderGenerations: maps.Clone(in.ProviderGenerations), Metadata: in.Metadata.Clone(), ClosureDigests: map[string]string{}}
	p := &Publication{inventory: maps.Clone(inventory)}
	for _, project := range projects {
		document := snapshot.Effective(project).Document()
		if len(document.ScopeTypes) != 0 || len(document.ScopeRelations) != 0 {
			catalog.ScopePoints = true
		}
		kinds, rels := indexes(document)
		if project == "" {
			catalog.Base, catalog.Relations = kinds, rels
		} else {
			catalog.Overlays[project], catalog.RelationOverlays[project] = kinds, rels
		}
	}
	readyNodes := ordinaryReadyNodes(in.ReadyNodes, in.Sources)
	var ready []driver.ScopeReadyProjection
	for _, project := range projects {
		binding := scopeclosure.Binding{StoreID: string(in.Base.StoreID), Incarnation: in.Base.Incarnation, Revision: revision, OntologyRevision: in.Source.Revision, Overlay: project, WorkflowGeneration: generation}
		image, err := scopeclosure.BuildContext(ctx, snapshot, binding, nodes, byOverlay[project], scopeclosure.PublicationLimits())
		if err != nil {
			return nil, err
		}
		if len(readyNodes) != 0 {
			direct, err := directReadyMemberships(catalog, snapshot, project, in.Sources)
			if err != nil {
				return nil, err
			}
			ready = append(ready, projectReadyScopes(snapshot.Effective(project), image, direct, readyNodes)...)
		}
		cert.ClosureDigests[project], err = image.Digest()
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(image)
		if err != nil {
			return nil, err
		}
		p.rows = append(p.rows, driver.DerivedRow{Key: rowKey(in.Source.Ref, revision, "closure", project), Value: raw})
	}
	if catalog.ScopePoints {
		for _, src := range in.Sources {
			if len(src.ProviderNode) == 0 {
				continue
			}
			if src.Namespace != in.WorkflowNamespace || src.Source.ID != src.Anchor.ID || generation == 0 {
				return nil, scopeclosure.ErrCoverage
			}
			p.rows = append(p.rows, driver.DerivedRow{Key: rowKey(in.Source.Ref, revision, "provider-node", src.Source.ID), Value: slices.Clone(src.ProviderNode)})
		}
	}
	build := driver.EdgePropertyBuild{Base: in.Base, OntologyDigest: snapshot.Digest(), Catalog: catalog, Sources: in.Sources, ScopeReady: ready, ReadySource: in.Source.Ref, ProviderGenerations: in.ProviderGenerations, Metadata: in.Metadata}
	build.MaintainClosure = true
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
		cert.ReadyProjectionContract = CurrentReadyProjection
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
	p.rows = append(p.rows, driver.DerivedRow{Key: rowKey(in.Source.Ref, revision, "certificate", ""), Value: raw})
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
	if p.inventory != nil {
		return fence.ExpectCheckpointInventory(ctx, p.inventory)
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
	if p.cert.SourceRevision != "" && rows[0].Revision != p.cert.SourceRevision {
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

func readCertificate(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot, publication model.Revision) (Certificate, string, error) {
	var cert Certificate
	view := r.Snapshot()
	if view.At == nil || source.Kind != "ontology" || !protectedRef(source.Ref) {
		return cert, "", scopeclosure.ErrCoverage
	}
	if order, err := publication.Compare(source.Revision); err != nil || order < 0 {
		return cert, "", scopeclosure.ErrCoverage
	}
	data, err := readRow(ctx, r, rowKey(source.Ref, publication, "certificate", ""), publication)
	if err != nil {
		return cert, "", err
	}
	err = json.Unmarshal(data, &cert)
	sourceRevision := cert.SourceRevision
	if sourceRevision == "" {
		sourceRevision = cert.Revision
	}
	if err != nil || cert.Version != "plug/scope-coverage/1" || (!cert.Source.IsID() || cert.Source.ID != source.Ref.ID || cert.Source.Branch.String() != source.Ref.Branch.String()) || cert.SourceDigest != driver.EdgePropertyBodyDigest(source.Body) || cert.Revision != publication || sourceRevision != source.Revision ||
		cert.MigrationRevision != compiled.MigrationRevision() || cert.OntologyDigest != compiled.Digest() || cert.StoreID == "" || cert.Incarnation != view.Incarnation || !validHash(cert.ProviderDigest) || !validHash(cert.ProjectionDigest) {
		return Certificate{}, "", scopeclosure.ErrCoverage
	}
	if _, ok := cert.ProviderGenerations[cert.WorkflowNamespace]; !ok {
		return Certificate{}, "", scopeclosure.ErrCoverage
	}
	return cert, certificateHash(data), nil
}

// ProviderNode reads one provider-owned node after the independently
// certified point index has returned its expected image digest.
func ProviderNode(ctx context.Context, r Reader, cert Certificate, id, hash string) (driver.ScopeProviderNode, error) {
	var n driver.ScopeProviderNode
	raw, err := readRow(ctx, r, rowKey(cert.Source, cert.Revision, "provider-node", id), cert.Revision)
	if err != nil {
		return n, err
	}
	if !validHash(hash) || certificateHash(raw) != hash || json.Unmarshal(raw, &n) != nil || n.ID != id || n.Type == "" || n.Status == "" || n.Name == "" || n.Partition == "" {
		return driver.ScopeProviderNode{}, scopeclosure.ErrCoverage
	}
	return n, nil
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
	view := r.Snapshot()
	if view.At == nil {
		return Certificate{}, scopeclosure.ErrCoverage
	}
	evidence, err := evidenceAt(ctx, compiled.Digest())
	if err != nil {
		return Certificate{}, err
	}
	cert, hash, err := readCertificate(ctx, r, source, compiled, evidence.Generation)
	if err != nil {
		return Certificate{}, err
	}
	if !matchesEpoch(evidence, cert, hash, *view.At) {
		return Certificate{}, scopeclosure.ErrCoverage
	}
	cert.ClosureThrough = evidence.ClosureThrough
	cert.PublicationDigest = hash
	cert.ClosureThrough = evidence.ClosureThrough
	cert.EndpointStatus = evidence.EndpointStatus
	return cert, nil
}

// The opaque digest commits every byte of the independent certificate. The
// typed fields additionally bind a reader to the exact installed store epoch.
func matchesEpoch(evidence driver.EdgePropertyCertificate, cert Certificate, hash string, at model.Revision) bool {
	return evidence.PublicationDigest == hash && validHash(hash) && evidence.StoreID == cert.StoreID && evidence.Incarnation == cert.Incarnation && evidence.Revision == at &&
		evidence.Generation == cert.Revision && evidence.DefinitionsDigest == cert.DefinitionsDigest && evidence.OntologyDigest == cert.OntologyDigest &&
		providerGenerationsMatch(evidence, cert, hash) && evidence.Metadata.Equal(cert.Metadata)
}

// providerGenerationsMatch keeps the exact contributor fence for graph
// publications. A forward workflow generation is accepted only when the
// storage driver supplies a receipt-only proof whose immutable item and
// relation sections remain unchanged.
func providerGenerationsMatch(evidence driver.EdgePropertyCertificate, cert Certificate, hash string) bool {
	if maps.Equal(evidence.ProviderGenerations, cert.ProviderGenerations) {
		return true
	}
	progress := evidence.ReceiptProgress
	if progress == nil || cert.WorkflowNamespace == "" || progress.Namespace != cert.WorkflowNamespace || progress.PublicationDigest != hash || progress.StoreID != cert.StoreID || progress.Incarnation != cert.Incarnation || progress.Installation != cert.Revision || progress.Through <= progress.Base {
		return false
	}
	installedWorkflowGeneration, installed := cert.ProviderGenerations[progress.Namespace]
	evidenceWorkflowGeneration, observed := evidence.ProviderGenerations[progress.Namespace]
	if !installed || !observed || installedWorkflowGeneration != progress.Base || evidenceWorkflowGeneration != progress.Through || evidence.ObservedInventory[progress.Namespace] != progress.Through {
		return false
	}
	if len(evidence.ProviderGenerations) != len(cert.ProviderGenerations) {
		return false
	}
	for namespace, generation := range cert.ProviderGenerations {
		if namespace == progress.Namespace {
			continue
		}
		if current, ok := evidence.ProviderGenerations[namespace]; !ok || current != generation {
			return false
		}
	}
	return true
}

// ClosureCovers checks the authenticated live interval for rebuild planning.
// An unavailable or stale certificate selects a rebuild, which must establish
// coverage from a fresh inventory. ReadClosure enforces coverage for reads.
func ClosureCovers(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot) (bool, error) {
	cert, err := Read(ctx, r, source, compiled)
	if errors.Is(err, scopeclosure.ErrCoverage) || errors.Is(err, driver.ErrUnsupported) || errors.Is(err, driver.ErrCheckpointConflict) {
		return false, nil
	}
	return err == nil && cert.coversClosure(r.Snapshot()), err
}

// coversClosure uses the interval the driver maintained under the graph
// publication fence. The serialized image and its hash remain bound to the
// original revision throughout that interval.
func (c Certificate) coversClosure(view driver.View) bool {
	if view.At == nil || !view.Branch.IsZero() || c.Revision.IsZero() {
		return false
	}
	through := c.ClosureThrough
	if through.IsZero() {
		through = c.Revision
	}
	lower, loErr := view.At.Compare(c.Revision)
	upper, hiErr := view.At.Compare(through)
	return loErr == nil && hiErr == nil && lower >= 0 && upper <= 0
}

func ReadClosure(ctx context.Context, r Reader, source driver.Record, compiled ontology.Snapshot, overlay string) (scopeclosure.Image, error) {
	var image scopeclosure.Image
	cert, err := Read(ctx, r, source, compiled)
	if err != nil {
		return image, err
	}
	if !cert.coversClosure(r.Snapshot()) {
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
	if !cert.coversClosure(r.Snapshot()) {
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
	cert, hash, err := readCertificate(ctx, r, source, snapshot, source.Revision)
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
	raw, err := readRow(ctx, r, rowKey(source.Ref, cert.Revision, "closure", overlay), cert.Revision)
	if err != nil {
		return image, err
	}
	binding := scopeclosure.Binding{StoreID: string(cert.StoreID), Incarnation: cert.Incarnation, Revision: cert.Revision, OntologyRevision: source.Revision, Overlay: overlay, WorkflowGeneration: cert.ProviderGenerations[cert.WorkflowNamespace]}
	return scopeclosure.ReadStored(raw, binding, cert.OntologyDigest, expected, materialize)
}

func verifyImageBounded(ctx context.Context, r Reader, source driver.Record, cert Certificate, overlay, relation, ancestor string, limits scopeclosure.Limits) (scopeclosure.Image, error) {
	var image scopeclosure.Image
	expected := cert.ClosureDigests[overlay]
	if !validHash(expected) {
		return image, scopeclosure.ErrCoverage
	}
	raw, err := readRow(ctx, r, rowKey(source.Ref, cert.Revision, "closure", overlay), cert.Revision)
	if err != nil {
		return image, err
	}
	binding := scopeclosure.Binding{StoreID: string(cert.StoreID), Incarnation: cert.Incarnation, Revision: cert.Revision, OntologyRevision: source.Revision, Overlay: overlay, WorkflowGeneration: cert.ProviderGenerations[cert.WorkflowNamespace]}
	return scopeclosure.ReadStoredBounded(raw, binding, cert.OntologyDigest, expected, relation, ancestor, limits)
}

// Only durable members with purely ordinary readiness can be served from this
// projection. A provider-owned relation can affect an ordinary endpoint even
// when the provider item itself is outside the selected scope.
func ordinaryReadyNodes(ready []recordimage.ReadyInputs, sources []driver.EdgePropertySource) map[string]recordimage.ReadyInputs {
	nodes := make(map[string]recordimage.ReadyInputs, len(ready))
	for _, row := range ready {
		nodes[row.ID] = row
	}
	for _, src := range sources {
		if src.Namespace != "" {
			for _, link := range src.Links {
				delete(nodes, src.Source.ID)
				delete(nodes, link.To.ID)
			}
		}
	}
	return nodes
}

// Direct membership follows the compiled property bucket across equivalent
// source overlays. Nested membership follows the selected closure image. In
// both cases the request's effective policy determines eligibility and order.
func projectReadyScopes(e ontology.Effective, image scopeclosure.Image, direct map[driver.ScopeReadyKey][]string, nodes map[string]recordimage.ReadyInputs) []driver.ScopeReadyProjection {
	type member struct {
		id    string
		depth int
	}
	memberships := make(map[driver.ScopeReadyKey][]member, len(direct))
	for key, ids := range direct {
		members := make([]member, len(ids))
		for i, id := range ids {
			members[i] = member{id, 1}
		}
		memberships[key] = members
	}
	for _, row := range image.Rows {
		key := driver.ScopeReadyKey{Overlay: image.Binding.Overlay, Relation: row.Relation, Target: row.Ancestor, Nested: true}
		memberships[key] = append(memberships[key], member{row.Member, row.Depth})
	}
	// The same member can occur in direct and nested scopes. Evaluate its
	// selected ordering once, including a negative result for a dynamic row.
	cache := make(map[string]*driver.ScopeReadyEntry)
	var projections []driver.ScopeReadyProjection
	for key, members := range memberships {
		p := driver.ScopeReadyProjection{ScopeReadyKey: key, Members: len(members)}
		for _, member := range members {
			p.Depth = max(p.Depth, member.depth)
			entry, seen := cache[member.id]
			if !seen {
				if n, ordinary := nodes[member.id]; ordinary {
					projected, ok := n.ScopeReadyEntry(e)
					if ok {
						entry = &projected
					}
				}
				cache[member.id] = entry
			}
			if entry == nil {
				break
			}
			p.Entries = append(p.Entries, *entry)
		}
		if len(p.Entries) != len(members) {
			continue
		}
		slices.SortFunc(p.Entries, func(a, b driver.ScopeReadyEntry) int {
			return cmp.Or(bytes.Compare(a.OrderKey, b.OrderKey), cmp.Compare(a.ID, b.ID))
		})
		projections = append(projections, p)
	}
	slices.SortFunc(projections, func(a, b driver.ScopeReadyProjection) int {
		return cmp.Or(cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.Target, b.Target), cmp.Compare(a.Index, b.Index))
	})
	return projections
}

// CheckpointSources exhaustively classifies the pinned inventory. The exact
// generations of every key fence the graph commit. Only graph contributors
// pin subsequent reads; metadata advances require a recognized owner codec.
func CheckpointSources(ctx context.Context, inventory driver.CheckpointInventory, provider driver.CheckpointExpectation) (driver.CheckpointSources, error) {
	var zero driver.CheckpointSources
	if inventory == nil || provider.Key != driver.SourcePlaneWorkflowNamespaceV1 || provider.StoreID == "" || provider.Incarnation != inventory.Snapshot().Incarnation {
		return zero, driver.ErrUnsupported
	}
	keys, err := inventory.CheckpointKeys()
	if err != nil {
		return zero, err
	}
	metadata := checkpointmeta.CoreOwners()
	s := driver.CheckpointSources{Contributors: map[string]uint64{provider.Key: 0}, Metadata: &metadata}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		cp, err := inventory.SourcePlaneCheckpoint(key)
		if err != nil {
			return zero, err
		}
		if cp.Generation == 0 {
			return zero, driver.ErrCheckpointConflict
		}
		if key == provider.Key {
			s.Contributors[key] = cp.Generation
			continue
		}
		owner, ok := metadata.Owner(key)
		if !ok || owner.Validate(key, cp.Payload) != nil {
			return zero, fmt.Errorf("%w: unauthenticated checkpoint namespace or payload", driver.ErrUnsupported)
		}
		metadata.Observed[key] = cp.Generation
	}
	if s.Contributors[provider.Key] != provider.Expected {
		return zero, driver.ErrCheckpointConflict
	}
	return s, nil
}
