package pipeline

import (
	"bytes"
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ProtectedCoverageBuilder obtains complete source evidence from the host's
// store and provider bindings. Requests carry only its independently checked
// commitment. A caller cannot supply an image to the canonical Writer.
type ProtectedCoverageBuilder func(context.Context, ProtectedApplyRequest) (*scopecoverage.Publication, error)

func WithProtectedCoverage(build ProtectedCoverageBuilder) Option {
	return func(c *config) { c.coverage = build }
}

// CoverageRefreshBuilder projects the final ordinary and provider images for
// a joined publication. A nil publication leaves the installed epoch in place.
type CoverageRefreshBuilder func(context.Context, driver.CoreSnapshotExpectation, []driver.Record, *driver.CheckpointMutation) (*scopecoverage.Publication, error)

func WithCoverageRefresh(build CoverageRefreshBuilder) Option {
	return func(c *config) { c.coverageRefresh = build }
}

func (w *Writer) prepareCoverageRefresh(ctx context.Context, p *prepared, writes map[string]*pending, mutation *driver.CheckpointMutation) (*scopecoverage.Publication, model.Revision, error) {
	if w.cfg.coverageRefresh == nil {
		return nil, "", nil
	}
	if mutation != nil && mutation.Key != driver.SourcePlaneWorkflowNamespaceV1 {
		mutation = nil
	}
	needed := mutation != nil
	for _, row := range writes {
		if needed || row.kind == "edge" {
			needed = true
			break
		}
		if row.kind != "bead" {
			continue
		}
		if row.deleted || len(row.before) == 0 {
			needed = true
			break
		}
		before, err := DecodeDocument(row.before)
		if err != nil {
			return nil, "", err
		}
		if coverageEndpoint(before) != coverageEndpoint(row.doc) || before.Project != row.doc.Project {
			needed = true
			break
		}
	}
	if !needed {
		return nil, "", nil
	}
	view := p.snapshot.Snapshot()
	if view.At == nil {
		return nil, "", driver.ErrUnsupported
	}
	n, err := view.At.Uint64()
	if err != nil || n == ^uint64(0) {
		return nil, "", driver.ErrUnsupported
	}
	meta, err := w.store.Meta(ctx)
	if err != nil {
		return nil, "", err
	}
	base := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: view.Incarnation, Head: *view.At}
	if view.Incarnation != meta.Incarnation {
		return nil, "", errStale
	}
	var changes []driver.Record
	stamp := w.cfg.now().UTC()
	for _, row := range writes {
		if row.kind != "bead" && row.kind != "edge" {
			continue
		}
		change := driver.Record{Kind: row.kind, Ref: row.ref}
		if !row.deleted {
			if row.doc.Name != "" {
				row.doc.Revision, row.doc.UpdatedAt = model.Natural64(n+1), &stamp
			}
			change.Body, err = row.body()
			if err != nil {
				return nil, "", err
			}
		}
		changes = append(changes, change)
	}
	for _, membership := range p.memberships {
		if p.changed[membership.edge.Source.ID] {
			row, err := membership.record(n + 1)
			if err != nil {
				return nil, "", err
			}
			changes = append(changes, row)
		}
	}
	refresh, err := w.cfg.coverageRefresh(ctx, base, changes, mutation)
	if errors.Is(err, driver.ErrCheckpointConflict) {
		err = errStale
	}
	return refresh, base.Head, err
}

func coverageEndpoint(doc Document) driver.EdgePropertyEndpoint {
	status, _ := doc.Fields["status"].(string)
	return driver.EdgePropertyEndpoint{Type: doc.Type, Status: status, Archived: doc.Archived}
}

func (w *Writer) protectedCoverage(ctx context.Context, req ProtectedApplyRequest) (*scopecoverage.Publication, error) {
	before, err := ontology.DecodeSource(req.Source.Before)
	if err != nil {
		return nil, failure("invalid_params", "invalid protected source before image")
	}
	after, err := ontology.DecodeSource(req.Source.After)
	if err != nil {
		return nil, failure("invalid_params", "invalid protected source after image")
	}
	old, problems := before.Candidate(req.Source.FromRevision)
	if len(problems) != 0 {
		return nil, failure("invalid_params", "invalid protected source contract")
	}
	head, err := req.BaseRevision.Uint64()
	if err != nil || head == ^uint64(0) {
		return nil, failure("ontology_plan_stale", "invalid publication revision")
	}
	revision := model.Natural64(head + 1)
	next, problems := after.Candidate(revision)
	if len(problems) != 0 {
		return nil, failure("invalid_params", "invalid protected candidate contract")
	}
	if (before.MigrationRevision == nil) != (after.MigrationRevision == nil) || before.MigrationRevision != nil && *before.MigrationRevision != *after.MigrationRevision {
		return nil, failure("invalid_params", "ontology.apply cannot change the migration revision")
	}
	if !ontology.RequiresInventory(before, after, old, next) {
		if req.CoverageDigest != "" {
			return nil, failure("ontology_plan_stale", "unexpected coverage commitment")
		}
		return nil, nil
	}
	if !bytes.Equal(req.Source.Before, req.Source.After) || len(changedRows(req)) != 0 {
		if after.CoverageRevision == nil || *after.CoverageRevision != revision {
			return nil, failure("ontology_plan_stale", "protected source does not bind its coverage publication")
		}
	}
	if w.cfg.coverage == nil || len(req.CoverageDigest) != 64 {
		return nil, failure(model.CodeUnsupported, "protected relation contract requires certified workflow checkpoint inventory")
	}
	p, err := w.cfg.coverage(ctx, req)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, failure(model.CodeUnsupported, "protected coverage is unavailable")
	}
	if err := p.CheckTarget(req.BaseRevision, req.Source.Ref, req.Source.After, next.Digest()); err != nil {
		return nil, failure("ontology_plan_stale", "protected certificate describes a different source")
	}
	hash, err := p.Digest()
	if err != nil || hash != req.CoverageDigest {
		return nil, failure("ontology_plan_stale", "protected provider or graph inventory changed")
	}
	return p, nil
}
