package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sourceindex"
)

func (t *transaction) clearSourceOverlay() {
	t.sourceOverlay = sourceindex.Overlay{}
	t.propertyStage = sourceindex.PropertyStage{}
	t.sourceCoverage = sourceindex.CoveragePair{}
	t.sourceCoverageValid = false
}

func (t *transaction) currentSourceCoverage(ctx context.Context) (sourceindex.CoveragePair, error) {
	if t.sourceCoverageValid && t.sourceCoverageIncarnation == t.meta.Incarnation && t.sourceCoverageHead.String() == t.meta.Head.String() {
		return t.sourceCoverage, nil
	}
	coverage, err := sourceindex.Postgres.ReadCoverage(ctx, t.sql, t.meta.Incarnation)
	if err == nil {
		at, e := t.meta.Head.Uint64()
		if e != nil {
			return sourceindex.CoveragePair{}, e
		}
		for _, c := range []sourceindex.Coverage{coverage.Parent, coverage.Links} {
			if c.Ready {
				if e = c.Require(at); e != nil {
					return sourceindex.CoveragePair{}, e
				}
			}
		}
		t.sourceCoverage = coverage
		t.sourceCoverageHead = t.meta.Head
		t.sourceCoverageIncarnation = t.meta.Incarnation
		t.sourceCoverageValid = true
	}
	return coverage, err
}
func (t *transaction) guardSourcePut(ctx context.Context, declaration *sourceindex.Declaration) error {
	coverage, err := t.currentSourceCoverage(ctx)
	if err != nil {
		return err
	}
	if declaration == nil && (coverage.Parent.Ready || coverage.Links.Ready) || declaration != nil && !declaration.Graph && coverage.Links.Ready {
		return fmt.Errorf("%w: certified source requires complete typed metadata", driver.ErrUnsupported)
	}
	if declaration != nil {
		return t.writable(driver.GraphBlockingSentinelLock)
	}
	return nil
}
func (t *transaction) PutHierarchyRecord(ctx context.Context, record driver.Record, parent *model.Ref) error {
	return t.putTypedSource(ctx, record, parent, nil, false, nil, nil)
}
func (t *transaction) PutGraphRecord(ctx context.Context, record driver.Record, parent *model.Ref, links []driver.SourceLink) error {
	return t.putTypedSource(ctx, record, parent, links, true, nil, nil)
}
func (t *transaction) PutProjectGraphRecord(ctx context.Context, record driver.Record, parent *model.Ref, links []driver.SourceLink, project string, states ...driver.EdgePropertyEndpoint) error {
	var endpoint *driver.EdgePropertyEndpoint
	if len(states) > 1 {
		return driver.ErrUnsupported
	}
	if len(states) == 1 {
		e := states[0]
		endpoint = &e
	}
	return t.putTypedSource(ctx, record, parent, links, true, &project, endpoint)
}

func (t *transaction) putTypedSource(ctx context.Context, record driver.Record, parent *model.Ref, links []driver.SourceLink, graph bool, project *string, endpoint *driver.EdgePropertyEndpoint) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	declare := sourceindex.Declare
	if t.nativeRecordSpool != nil {
		declare = sourceindex.DeclareRestoreTopology
	}
	declaration, err := declare(record, parent, links, graph)
	if err != nil {
		return err
	}
	declaration.Project = project
	declaration.Endpoint = endpoint
	return t.putSourceRecord(ctx, record, &declaration)
}
func (t *transaction) prepareSourcePublication(ctx context.Context, revision model.Revision) (sourceindex.Plan, error) {
	next := t.meta
	next.Head = revision
	if t.restore != nil {
		next = *t.restore
	}
	empty := false
	if t.meta.Head.IsZero() {
		err := t.restoreEmpty(ctx)
		if err == nil {
			empty = true
		} else if !errors.Is(err, driver.ErrRestoreTargetNotEmpty) {
			return sourceindex.Plan{}, err
		}
	}
	graphKey, _ := keyID(driver.GraphBlockingSentinelLock)
	_, bumped := t.bumps[graphKey]
	return sourceindex.Postgres.Prepare(ctx, t.sql, t.meta, next, empty, t.records, t.identities, &t.sourceOverlay, func() error { return t.writable(driver.GraphBlockingSentinelLock) }, bumped, t.nativeRecordSpool)
}

func (t *transaction) prepareImportedSources(ctx context.Context, meta driver.Meta) (sourceindex.Plan, error) {
	graphKey, _ := keyID(driver.GraphBlockingSentinelLock)
	_, bumped := t.bumps[graphKey]
	return sourceindex.Postgres.PrepareImport(ctx, t.sql, t.meta, meta, t.records, t.identities, &t.sourceOverlay, func() error { return t.writable(driver.GraphBlockingSentinelLock) }, bumped)
}

func (r *reader) HierarchyChildren(ctx context.Context, parents []model.Ref, limit int) ([]driver.Record, bool, error) {
	return r.HierarchyChildrenExcluding(ctx, parents, nil, limit)
}
func (r *reader) HierarchyChildrenExcluding(ctx context.Context, parents, excluded []model.Ref, limit int) ([]driver.Record, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, false, err
	}
	return r.selectIndexedSources(ctx, sourceindex.Request{Refs: parents, Excluded: excluded, Limit: limit}, nil)
}
func (r *reader) InverseSourceLinks(ctx context.Context, targets []model.Ref, kinds []driver.IncomingLinkKind, excluded []model.Ref, limit int) ([]driver.Record, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, false, err
	}
	return r.selectIndexedSources(ctx, sourceindex.Request{Refs: targets, Kinds: kinds, Excluded: excluded, Limit: limit, Inverse: true}, nil)
}
func (r *reader) selectIndexedSources(ctx context.Context, request sourceindex.Request, work *sourceindex.Work) ([]driver.Record, bool, error) {
	var overlay *sourceindex.Overlay
	var records map[string]*driver.Record
	// Ordinary readers pin a repeatable-read snapshot. A pre-Head writer is
	// READ COMMITTED, so every selected Body must use its exact historical PK.
	request.Historical = r.at != mustRevision(r.meta.Head) || r.writer != nil && !r.writer.hasHead
	if r.writer != nil {
		overlay = &r.writer.sourceOverlay
		records = r.writer.records
	}
	return sourceindex.Postgres.Select(ctx, r.sql, r.meta, r.at, request, overlay, records, work)
}
func mustRevision(revision model.Revision) uint64 { value, _ := revision.Uint64(); return value }

var _ driver.HierarchySourceWriter = (*transaction)(nil)
var _ driver.GraphSourceWriter = (*transaction)(nil)
var _ driver.HierarchyChildrenExcludingReader = (*reader)(nil)
var _ driver.InverseSourceLinksReader = (*reader)(nil)

func (t *transaction) StageEdgePropertyIndex(ctx context.Context, build driver.EdgePropertyBuild) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.restore != nil {
		return driver.ErrUnsupported
	}
	if err := build.Base.Check(t.meta); err != nil {
		return err
	}
	return t.propertyStage.StageBuild(build)
}
func (t *transaction) StageEdgePropertySource(ctx context.Context, source driver.EdgePropertySource) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.nativeRecordSpool != nil {
		return driver.ErrUnsupported
	}
	return t.propertyStage.StageSource(source)
}
func (r *reader) EdgePropertyInstallation(ctx context.Context, digest string, generation model.Revision) (driver.EdgePropertyCertificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	if r.writer != nil && (len(r.writer.records)+len(r.writer.checkpointWrites) > 0 || r.writer.propertyStage.Build != nil) {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	return sourceindex.Postgres.PropertyInstallation(ctx, r.sql, r.meta, r.at, digest, generation)
}
func (r *reader) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	return r.propertyCoverage(ctx, digest, true)
}

func (r *reader) EdgePropertyDefinitions(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	return r.propertyCoverage(ctx, digest, false)
}

func (r *reader) propertyCoverage(ctx context.Context, digest string, requireRelations bool) (driver.EdgePropertyCertificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	if r.writer != nil && (len(r.writer.records)+len(r.writer.checkpointWrites) > 0 || r.writer.propertyStage.Build != nil) {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	return r.propertyEpoch.PropertyCoverage(ctx, sourceindex.Postgres, r.sql, r.meta, r.at, digest, requireRelations)
}
func (r *reader) LookupEdgeProperty(ctx context.Context, query driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, false, err
	}
	if r.writer != nil && (len(r.writer.records)+len(r.writer.checkpointWrites) > 0 || r.writer.propertyStage.Build != nil) {
		return nil, false, driver.ErrUnsupported
	}
	return r.propertyEpoch.LookupProperty(ctx, sourceindex.Postgres, r.sql, r.meta, r.at, query)
}

var _ driver.EdgePropertyIndexReader = (*reader)(nil)
var _ driver.EdgePropertyIndexWriter = (*transaction)(nil)

func (r *reader) NameReservation(ctx context.Context, name string) (driver.NameReservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return driver.NameReservation{}, err
	}
	if t := r.writer; t != nil {
		return sourceindex.Postgres.NameReservation(ctx, r.sql, r.meta, r.at, name, t.records, t.derived)
	}
	return sourceindex.Postgres.NameReservation(ctx, r.sql, r.meta, r.at, name, nil, nil)
}

var _ driver.NameRegistryReader = (*reader)(nil)
var _ driver.NameRegistryReader = (*transaction)(nil)

func (r *reader) SelectScopeReady(ctx context.Context, query driver.ScopeReadyQuery) (driver.ScopeReadyPage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return driver.ScopeReadyPage{}, err
	}
	if r.writer != nil {
		return driver.ScopeReadyPage{}, driver.ErrUnsupported
	}
	return sourceindex.Postgres.SelectScopeReady(ctx, r.sql, r.meta, r.at, query)
}

var _ driver.ScopeReadyReader = (*reader)(nil)
