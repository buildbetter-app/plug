package service

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// ReadCyclesFrom accepts an ID-only visibility check on a pinned content reader.
func (s *Service) ReadCyclesFrom(ctx context.Context, by model.PrincipalRef, reader driver.Reader, req CyclesRequest, readable func(context.Context, model.Ref) (bool, error)) (CyclesResult, error) {
	return s.ReadCyclesWithRouting(ctx, by, reader, req, cycleRefAuthorizer(readable))
}

// ReadCyclesWithRouting keeps the provider address, membership and owner
// visibility on the same observation used to construct each cycle.
func (s *Service) ReadCyclesWithRouting(ctx context.Context, by model.PrincipalRef, reader driver.Reader, req CyclesRequest, readable CycleAuthorizer) (CyclesResult, error) {
	if !req.IncludeEphemeral && req.Scope == nil {
		return s.ontology.readCycles(ctx, reader, req, readable, s.identityVerifier)
	}
	limit, err := cycleLimit(req)
	if err != nil {
		return CyclesResult{}, err
	}
	if reader == nil || reader.Snapshot().At == nil {
		return CyclesResult{}, failure("invalid_params", "cycle reporting requires a pinned snapshot")
	}
	provider := s.workflowProvider()
	if req.IncludeEphemeral && provider == nil {
		return CyclesResult{}, ephemeralCycleCapabilityFailure()
	}
	view := reader.Snapshot()
	asOf := AsOf{Revision: *view.At, Incarnation: view.Incarnation}
	var graph map[string]cycleRow
	var members map[string]bool
	if req.Scope != nil {
		if err := s.AuthorizeScopeAt(ctx, by, reader, *req.Scope.Model()); err != nil {
			return CyclesResult{}, err
		}
		selected, err := s.selectScope(ctx, reader, req.Project, req.Scope, req.ScopeBudget, false)
		if err != nil {
			return CyclesResult{}, err
		}
		members = selected.MemberIDs
		graph = make(map[string]cycleRow, len(selected.Rows))
		for id, row := range selected.Rows {
			graph[id] = cycleRow{project: row.doc.Project, links: row.doc.Links}
		}
		if !req.IncludeEphemeral {
			return readCycleGraph(ctx, graph, req, limit, asOf, readable)
		}
	} else {
		graph, err = s.ontology.readCycleRows(ctx, reader, s.identityVerifier)
		if err != nil {
			return CyclesResult{}, err
		}
	}
	var snapshot workflowplugin.CycleSnapshot
	if members == nil {
		snapshot, err = provider.ReadCycleSnapshot(ctx, by, workflowMeta(by, "bead.cycles", req.Project, req.Agent))
	} else {
		snapshot, err = provider.ReadScopedCycleSnapshot(ctx, by, workflowMeta(by, "bead.cycles", "", req.Agent), members)
	}
	if err != nil {
		if errors.Is(err, driver.ErrUnsupported) {
			return CyclesResult{}, ephemeralCycleCapabilityFailure()
		}
		if errors.Is(err, driver.ErrCheckpointConflict) {
			return CyclesResult{}, failure("write_conflict", "workflow cycle snapshot binding changed")
		}
		return CyclesResult{}, mapped(err)
	}
	if members != nil {
		covered, err := s.scopeCoversWorkflow(ctx, reader, req.Project, snapshot.Head, snapshot.Namespace)
		if err != nil {
			return CyclesResult{}, err
		}
		if !covered {
			return CyclesResult{}, failure("write_conflict", "workflow cycle snapshot binding changed")
		}
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return CyclesResult{}, mapped(err)
	}
	if snapshot.Head.StoreID != meta.StoreID || snapshot.Head.Incarnation != view.Incarnation || snapshot.Head.Head.String() != view.At.String() || snapshot.Head.Check(meta) != nil {
		return CyclesResult{}, failure("write_conflict", "workflow cycle snapshot binding changed")
	}
	for _, node := range snapshot.Nodes {
		if _, exists := graph[node.ID]; exists {
			return CyclesResult{}, failure("internal_error", "cycle graph has conflicting plane identities")
		}
		graph[node.ID] = cycleRow{project: node.Project, workflow: true, missing: !node.Readable}
	}
	for _, edge := range snapshot.Edges {
		row, exists := graph[edge.From.ID]
		if !exists {
			row.missing = true
		}
		row.links = append(row.links, pipeline.Link{To: edge.To, Kind: edge.Kind})
		graph[edge.From.ID] = row
	}
	return readCycleGraph(ctx, graph, req, limit, asOf, readable)
}
