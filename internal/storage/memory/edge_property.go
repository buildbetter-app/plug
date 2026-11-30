package memory

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sourceindex"
)

type propertyAnchor struct{ ns, key string }
type propertyPair struct{ source, target string }
type propertyPosting struct {
	counts             map[propertyPair]int
	bySource, byTarget []propertyPair
}
type propertyRoot struct {
	relationStale  bool
	endpoints      map[string]string
	at             uint64
	closureThrough uint64
	cert           driver.EdgePropertyCertificate
	catalog        driver.EdgePropertyCatalog
	anchors        map[propertyAnchor]map[sourceindex.PropertyFact]bool
	buckets        map[string]propertyPosting
}

func (t *transaction) StageEdgePropertyIndex(ctx context.Context, build driver.EdgePropertyBuild) error {
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.restore != nil {
		return driver.ErrUnsupported
	}
	if err := build.Base.Check(t.base.meta); err != nil {
		return err
	}
	return t.propertyStage.StageBuild(build)
}
func (t *transaction) StageEdgePropertySource(ctx context.Context, source driver.EdgePropertySource) error {
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	return t.propertyStage.StageSource(source)
}

func checkpointGenerations(checkpoints map[string]driver.Checkpoint) map[string]uint64 {
	gens := make(map[string]uint64, len(checkpoints))
	for ns, cp := range checkpoints {
		gens[ns] = cp.Generation
	}
	return gens
}

func (t *transaction) publishProperties(ctx context.Context, next *state) error {
	build := t.propertyStage.Build
	prior := t.store.state.propertyRoots
	if build == nil && len(prior) == 0 {
		return nil
	}
	at, err := next.meta.Head.Uint64()
	if err != nil {
		return err
	}
	root := propertyRoot{at: at}
	var newSources []driver.EdgePropertySource
	var removals []propertyAnchor
	if build != nil {
		if err := build.Base.Check(t.store.state.meta); err != nil {
			return err
		}
		pending := sourceindex.OrdinaryBuild(build)
		for id, r := range next.records {
			if err := ctx.Err(); err != nil {
				return err
			}
			if r.Kind != "bead" && r.Kind != "edge" {
				continue
			}
			if err := sourceindex.VerifyImage(pending, id, r.Body); err != nil {
				return err
			}
		}
		if len(pending) != 0 {
			return fmt.Errorf("%w: edge index contains absent anchors", driver.ErrUnsupported)
		}
		gens := checkpointGenerations(t.store.checkpoints)
		for key, cp := range t.checkpointWrites {
			gens[key] = cp.Generation
		}
		owners := driver.CheckpointSources{Contributors: build.ProviderGenerations, Metadata: build.Metadata}
		if err := sourceindex.CheckGenerations(owners.Complete(), gens); err != nil {
			return err
		}
		if err := sourceindex.CheckCheckpointSources(owners, gens, true, func(key string, _ uint64) ([]byte, error) {
			if staged, ok := t.checkpointWrites[key]; ok {
				return staged.Payload, nil
			}
			return t.store.checkpoints[key].Payload, nil
		}); err != nil {
			return err
		}
		digest, err := build.Catalog.Digest()
		if err != nil {
			return err
		}
		root.cert = driver.EdgePropertyCertificate{PublicationDigest: build.PublicationDigest, StoreID: next.meta.StoreID, Incarnation: next.meta.Incarnation, Generation: next.meta.Head, OntologyDigest: build.OntologyDigest, DefinitionsDigest: digest, ProviderGenerations: build.ProviderGenerations, Metadata: build.Metadata}
		if build.MaintainClosure {
			root.closureThrough = at
		}
		root.catalog = build.Catalog
		root.anchors = map[propertyAnchor]map[sourceindex.PropertyFact]bool{}
		root.buckets = map[string]propertyPosting{}
		newSources = build.Sources
		if sourceindex.HasRelationIndexes(root.catalog) || root.closureThrough != 0 {
			root.endpoints = map[string]string{}
			for _, s := range newSources {
				if token := sourceindex.EndpointKey(s); s.Namespace == "" && token != "" {
					id, err := recordKey(s.Anchor)
					if err != nil {
						return err
					}
					root.endpoints[id] = token
				}
			}
		}
	} else {
		if t.restore != nil {
			return driver.ErrUnsupported
		}
		root = *prior[len(prior)-1]
		root.at = at
		closureReady := root.closureThrough != 0 && root.closureThrough == at-1
		for id, r := range t.records {
			kind := t.store.state.kinds[id]
			if kind == "edge" || r != nil && r.Kind == "edge" || r == nil && kind == "bead" {
				closureReady = false
			}
		}
		overlayReady := closureReady
		for id, r := range t.records {
			kind := t.store.state.kinds[id]
			if r == nil && kind == "bead" && root.endpoints != nil {
				root.relationStale = true
			}
			anchor := propertyAnchor{"", id}
			if _, ok := root.anchors[anchor]; ok {
				removals = append(removals, anchor)
			}
			if r == nil || r.Kind != "bead" && r.Kind != "edge" {
				continue
			}
			decl := t.sourceDeclarations[id]
			d := sourceindex.Declaration{Graph: decl.graph, Project: decl.project, Endpoint: decl.endpoint}
			for _, l := range decl.links {
				d.Links = append(d.Links, driver.SourceLink{Kind: l.kind, To: l.target, Properties: l.properties, Relation: l.relation, Active: l.active})
			}
			s, err := t.propertyStage.ChangeSource(*r, d)
			if err != nil {
				return err
			}
			if overlayReady && r.Kind == "bead" {
				sourceindex.PreserveEndpointOverlay(root.endpoints[id], &s)
			}
			if root.endpoints != nil && r.Kind == "bead" && (root.endpoints[id] == "" || root.endpoints[id] != sourceindex.EndpointKey(s)) {
				root.relationStale = true
				closureReady = false
			}
			newSources = append(newSources, s)
		}
		if closureReady {
			root.closureThrough = at
		}
		if len(removals) == 0 && len(newSources) == 0 && root.relationStale == prior[len(prior)-1].relationStale {
			if closureReady {
				next.propertyRoots = append(prior[:len(prior):len(prior)], &root)
			}
			return nil
		}
		root.anchors = maps.Clone(root.anchors)
		root.buckets = maps.Clone(root.buckets)
	}
	deltas := map[string]map[propertyPair]int{}
	delta := func(f sourceindex.PropertyFact, n int) {
		if deltas[f.Bucket] == nil {
			deltas[f.Bucket] = map[propertyPair]int{}
		}
		deltas[f.Bucket][propertyPair{f.Source, f.Target}] += n
	}
	for _, anchor := range removals {
		for f := range root.anchors[anchor] {
			delta(f, -1)
		}
		delete(root.anchors, anchor)
	}
	for _, s := range newSources {
		if err := ctx.Err(); err != nil {
			return err
		}
		id, err := recordKey(s.Anchor)
		if err != nil {
			return err
		}
		facts, err := sourceindex.SourceFacts(root.catalog, s)
		if err != nil {
			return err
		}
		if len(facts) == 0 {
			continue
		}
		root.anchors[propertyAnchor{s.Namespace, id}] = facts
		for f := range facts {
			delta(f, 1)
		}
	}
	for k, changes := range deltas {
		counts := maps.Clone(root.buckets[k].counts)
		if counts == nil {
			counts = map[propertyPair]int{}
		}
		for pair, n := range changes {
			counts[pair] += n
			if counts[pair] == 0 {
				delete(counts, pair)
			}
		}
		if len(counts) == 0 {
			delete(root.buckets, k)
			continue
		}
		b := propertyPosting{counts: counts, bySource: slices.Collect(maps.Keys(counts))}
		b.byTarget = slices.Clone(b.bySource)
		slices.SortFunc(b.bySource, func(a, b propertyPair) int {
			if n := strings.Compare(a.source, b.source); n != 0 {
				return n
			}
			return strings.Compare(a.target, b.target)
		})
		slices.SortFunc(b.byTarget, func(a, b propertyPair) int {
			if n := strings.Compare(a.target, b.target); n != 0 {
				return n
			}
			return strings.Compare(a.source, b.source)
		})
		root.buckets[k] = b
	}
	next.propertyRoots = append(prior[:len(prior):len(prior)], &root)
	return nil
}

func (r *reader) propertyRoot(digest string) (*propertyRoot, error) {
	roots := r.state.propertyRoots
	i := sort.Search(len(roots), func(i int) bool { return roots[i].at > r.at })
	if i == 0 {
		return nil, driver.ErrUnsupported
	}
	root := roots[i-1]
	if root.cert.OntologyDigest != digest || root.cert.Incarnation != r.incarnation {
		return nil, driver.ErrUnsupported
	}
	owners := driver.CheckpointSources{Contributors: root.cert.ProviderGenerations, Metadata: root.cert.Metadata}
	if r.state.receiptProgress.Covers(root.cert) {
		owners.Contributors = maps.Clone(owners.Contributors)
		owners.Contributors[driver.SourcePlaneWorkflowNamespaceV1] = r.state.receiptProgress.Through
	}
	if err := sourceindex.CheckCheckpointSources(owners, checkpointGenerations(r.propertyCheckpoints), false, func(key string, _ uint64) ([]byte, error) { return r.propertyCheckpoints[key].Payload, nil }); err != nil {
		return nil, err
	}
	return root, nil
}
func (r *reader) EdgePropertyInstallation(ctx context.Context, digest string, generation model.Revision) (driver.EdgePropertyCertificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.check(ctx); err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	g, err := generation.Uint64()
	if err != nil || g == 0 || g > r.at {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	roots := r.state.propertyRoots
	i := sort.Search(len(roots), func(i int) bool { return roots[i].at >= g })
	if i == len(roots) || roots[i].at > r.at {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	c := roots[i].cert
	if c.Generation != generation || c.Incarnation != r.incarnation || c.OntologyDigest != digest || c.PublicationDigest == "" {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	c.Revision = model.Natural64(r.at)
	c.ProviderGenerations = maps.Clone(c.ProviderGenerations)
	c.Metadata = c.Metadata.Clone()
	return c, nil
}
func (r *reader) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	return r.propertyCoverage(ctx, digest, true)
}

func (r *reader) EdgePropertyDefinitions(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	return r.propertyCoverage(ctx, digest, false)
}

func (r *reader) propertyCoverage(ctx context.Context, digest string, requireRelations bool) (driver.EdgePropertyCertificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.check(ctx); err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	root, err := r.propertyRoot(digest)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	if requireRelations && root.relationStale {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	c := root.cert
	c.ObservedInventory = checkpointGenerations(r.propertyCheckpoints)
	for key := range c.ProviderGenerations {
		if _, present := c.ObservedInventory[key]; !present {
			c.ObservedInventory[key] = 0
		}
	}
	if requireRelations {
		if root.closureThrough != 0 && root.closureThrough >= r.at {
			c.ClosureThrough = model.Natural64(r.at)
		}
		if progress := r.state.receiptProgress; progress != nil && progress.Covers(root.cert) {
			c.ProviderGenerations = maps.Clone(c.ProviderGenerations)
			c.ProviderGenerations[progress.Namespace] = progress.Through
			c.ReceiptProgress = &driver.EdgePropertyReceiptProgress{
				StoreID: progress.StoreID, Incarnation: progress.Incarnation,
				PublicationDigest: progress.Publication, Installation: progress.Installation,
				Namespace: progress.Namespace, Base: progress.Base, Through: progress.Through,
			}
		}
	}
	c.Revision = model.Natural64(r.at)
	c.ProviderGenerations = maps.Clone(c.ProviderGenerations)
	c.Metadata = c.Metadata.Clone()
	return c, nil
}
func (r *reader) LookupEdgeProperty(ctx context.Context, q driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.check(ctx); err != nil {
		return nil, false, err
	}
	root, err := r.propertyRoot(q.OntologyDigest)
	if err != nil {
		return nil, false, err
	}
	if q.Relation != "" && root.relationStale {
		return nil, false, driver.ErrUnsupported
	}
	k, err := sourceindex.QueryBucket(root.catalog, q)
	if err != nil {
		return nil, false, err
	}
	b := root.buckets[k]
	pairs := b.bySource
	var lower int
	if q.Source != nil {
		lower = sort.Search(len(pairs), func(i int) bool {
			return pairs[i].source > q.Source.ID || pairs[i].source == q.Source.ID && (q.Target == nil || pairs[i].target >= q.Target.ID)
		})
	} else if q.Target != nil {
		pairs = b.byTarget
		lower = sort.Search(len(pairs), func(i int) bool { return pairs[i].target >= q.Target.ID })
	}
	var rows []driver.EdgePropertyMatch
	for _, p := range pairs[lower:] {
		if q.Source != nil && p.source != q.Source.ID || q.Target != nil && p.target != q.Target.ID {
			break
		}
		if len(rows) == q.Limit {
			return rows, true, nil
		}
		rows = append(rows, driver.EdgePropertyMatch{Source: model.RefByID(p.source, model.Natural64(0)), Target: model.RefByID(p.target, model.Natural64(0))})
	}
	return rows, false, nil
}

func (t *transaction) propertyReader(ctx context.Context) (*reader, error) {
	s := t.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	if len(t.records)+len(t.checkpointWrites) != 0 || t.propertyStage.Build != nil {
		return nil, driver.ErrUnsupported
	}
	r, err := newReader(t.base, driver.View{Incarnation: t.incarnation}, s.now)
	if err == nil {
		r.propertyCheckpoints = maps.Clone(s.checkpoints)
	}
	return r, err
}
func (t *transaction) EdgePropertyInstallation(ctx context.Context, digest string, generation model.Revision) (driver.EdgePropertyCertificate, error) {
	r, err := t.propertyReader(ctx)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	return r.EdgePropertyInstallation(ctx, digest, generation)
}
func (t *transaction) EdgePropertyDefinitions(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	r, err := t.propertyReader(ctx)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	return r.EdgePropertyDefinitions(ctx, digest)
}
func (t *transaction) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	r, err := t.propertyReader(ctx)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	return r.EdgePropertyCoverage(ctx, digest)
}
func (t *transaction) LookupEdgeProperty(ctx context.Context, q driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error) {
	r, err := t.propertyReader(ctx)
	if err != nil {
		return nil, false, err
	}
	return r.LookupEdgeProperty(ctx, q)
}

var _ driver.EdgePropertyIndexReader = (*reader)(nil)
var _ driver.EdgePropertyIndexReader = (*transaction)(nil)
var _ driver.EdgePropertyIndexWriter = (*transaction)(nil)

// A checkpoint-only save forks the small state header so existing readers
// retain both the previous physical generation and its installation proof.
func (s *state) withWorkflowReceipt(before, after driver.Checkpoint) *state {
	if len(s.propertyRoots) == 0 {
		return s
	}
	cert := s.propertyRoots[len(s.propertyRoots)-1].cert
	progress := sourceindex.AdvanceReceipt(cert, s.receiptProgress, before, after)
	if progress == nil || cert.Incarnation != s.meta.Incarnation {
		return s
	}
	next := *s
	next.receiptProgress = progress
	return &next
}
