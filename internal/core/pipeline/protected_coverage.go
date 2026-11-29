package pipeline

import (
	"bytes"
	"context"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
)

// ProtectedCoverageBuilder obtains complete source evidence from the host's
// store and provider bindings. Requests carry only its independently checked
// commitment. A caller cannot supply an image to the canonical Writer.
type ProtectedCoverageBuilder func(context.Context, ProtectedApplyRequest) (*scopecoverage.Publication, error)

func WithProtectedCoverage(build ProtectedCoverageBuilder) Option {
	return func(c *config) { c.coverage = build }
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
