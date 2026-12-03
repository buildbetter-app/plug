package service

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// QueueRequest queries, counts, or claims from a named Format-G queue declared
// in edition2.Catalog.Queues.
type QueueRequest struct {
	Queue       string
	Project     string
	Scope       *ScopeSelector
	ScopeBudget ScopeBudget
	Filter      *Filter
	Limit       int
	Position    *PagePosition
	GroupByType bool
}

// resolveGQueueOrder selects the active ReadyOrder using Edition-2 precedence:
// consumer -> type -> workflow -> queue.
func resolveGQueueOrder(cat *edition2.Catalog, q edition2.Queue, consumer *edition2.QueueConsumer, typ string) edition2.ReadyOrder {
	if consumer != nil && consumer.Order != nil {
		return *consumer.Order
	}
	if t, ok := cat.Types[typ]; ok {
		if t.ReadyOrder != nil {
			return *t.ReadyOrder
		}
		if w, ok := cat.Workflows[t.Workflow]; ok && w.ReadyOrder != nil {
			return *w.ReadyOrder
		}
	}
	if q.Order != nil {
		return *q.Order
	}
	return edition2.ReadyOrder{}
}

// readyQueueItemsFromGraph evaluates the Format-G queues["ready"] definition
// on a pure Format-G store for bead.ready / bead.claimNext.
func (s *Service) readyQueueItemsFromGraph(
	ctx context.Context,
	by model.PrincipalRef,
	req ReadyRequest,
	r driver.Reader,
	graph map[string]storedBead,
	workflowBlocked map[string]bool,
	now time.Time,
	rules *readyRules,
) ([]Bead, map[string]readyOrderKey, error) {
	effective := rules.ontology.effective(req.Project)
	cat := effective.Edition2G()
	if cat == nil {
		return nil, nil, nil
	}
	q, hasQueue := cat.Queues["ready"]
	if !hasQueue {
		return []Bead{}, map[string]readyOrderKey{}, nil
	}
	var consumer *edition2.QueueConsumer
	if req.claimNext {
		consumer = q.Consumers.Claim
	} else {
		consumer = q.Consumers.List
	}
	if consumer == nil {
		return []Bead{}, map[string]readyOrderKey{}, nil
	}
	parents, err := s.parentFilter(ctx, r, req.Filter, true)
	if err != nil {
		return nil, nil, err
	}
	shared := req.readyGraph != nil && req.readyGraph.image != nil && req.readyGraph.image.sources != nil
	eligible, keys, err := s.evaluateGQueueFromGraph(ctx, effective, cat, q, consumer, req.Project, req.Scope, req.Filter, parents, req.readyGraph, graph, workflowBlocked, now, rules.ontology, req.authorizationFilter, shared, r)
	if err != nil {
		return nil, nil, err
	}
	ids := sortedIDs(eligible)
	sortReadyIDs(ids, keys)
	items := make([]Bead, 0, len(ids))
	for _, id := range ids {
		row := eligible[id]
		bead, err := readyBeadValue(row, shared)
		if err != nil {
			return nil, nil, err
		}
		bead.CreatedAt = keys[id].CreatedAt
		items = append(items, bead)
	}
	return items, keys, nil
}

func (s *Service) evaluateGQueueFromGraph(
	ctx context.Context,
	effective ontology.Effective,
	cat *edition2.Catalog,
	q edition2.Queue,
	consumer *edition2.QueueConsumer,
	project string,
	scope *ScopeSelector,
	filter *Filter,
	parents map[string]bool,
	readyGraph *readyGraphSelection,
	graph map[string]storedBead,
	workflowBlocked map[string]bool,
	now time.Time,
	ont *Ontology,
	authFilter ReadyAuthorizer,
	shared bool,
	r driver.Reader,
) (map[string]storedBead, map[string]readyOrderKey, error) {
	eligible := map[string]storedBead{}
	keys := map[string]readyOrderKey{}
	var excludedDefaults []string
	if consumer != nil && consumer.SelectionDefaults != nil {
		excludedDefaults = consumer.SelectionDefaults.ExcludedTypes
	}
	explicitTypes := filter != nil && len(filter.Types) > 0
	for _, id := range sortedIDs(graph) {
		if scope != nil && readyGraph != nil && !readyGraph.scopeMembers[id] {
			continue
		}
		row := graph[id]
		if parents != nil && !parents[id] {
			continue
		}
		if scope == nil && row.doc.Project != project {
			continue
		}
		if !slices.Contains(q.CandidateTypes, row.doc.Type) {
			continue
		}
		if !explicitTypes && len(excludedDefaults) > 0 && slices.Contains(excludedDefaults, row.doc.Type) {
			continue
		}
		if filter != nil {
			if !matchesFilterSurface(row, project, scope, filter, true) {
				continue
			}
		}
		if workflowBlocked != nil && workflowBlocked[id] {
			continue
		}
		if row.doc.Lease != nil {
			lease, err := s.effectiveLease(ctx, row.doc.ID, row.doc.Lease)
			if err != nil {
				return nil, nil, err
			}
			if now.Before(lease.ExpiresAt) {
				continue
			}
		}
		factSource := &serviceFactSource{
			ctx:   ctx,
			o:     ont,
			doc:   row.doc,
			graph: graph,
		}
		edRow := factSource.edition2Row(row.doc)
		val, err := cat.EvalPredicateWithFacts(row.doc.Type, q.Predicate, edRow, factSource)
		if err != nil {
			return nil, nil, err
		}
		if val != edition2.True {
			continue
		}
		if consumer != nil && consumer.Predicate != nil {
			cVal, err := cat.EvalPredicateWithFacts(row.doc.Type, *consumer.Predicate, edRow, factSource)
			if err != nil {
				return nil, nil, err
			}
			if cVal != edition2.True {
				continue
			}
		}
		if authFilter != nil {
			bead, err := readyBeadValue(row, shared)
			if err != nil {
				return nil, nil, err
			}
			allowed, err := authFilter(ctx, r, bead)
			if err != nil {
				return nil, nil, err
			}
			if !allowed {
				continue
			}
		}
		createdAt, known := row.doc.CreationTime()
		if !known {
			return nil, nil, &model.Error{Message: "queue order requires persisted creation time", Data: model.ErrorData{Code: "internal_error", Details: map[string]any{"reason": "ready_creation_time_unavailable"}}}
		}
		order := resolveGQueueOrder(cat, q, consumer, row.doc.Type)
		tuple, problems := effective.GOrderTuple(order, row.doc.Type, id, row.doc.Fields, createdAt, now)
		if len(problems) != 0 {
			return nil, nil, failure("internal_error", "invalid persisted queue order field")
		}
		eligible[id] = row
		keys[id] = readyOrderKey{ReadySortKey: pipeline.ReadySortKey{CreatedAt: createdAt}, declared: tuple}
	}
	return eligible, keys, nil
}

// QueueList evaluates a named Format-G queue's list consumer.
func (s *Service) QueueList(ctx context.Context, by model.PrincipalRef, req QueueRequest) (BeadPage, error) {
	if err := s.admit(ctx, by); err != nil {
		return BeadPage{}, err
	}
	if strings.TrimSpace(req.Queue) == "" {
		return BeadPage{}, failure("invalid_params", "queue name is required")
	}
	limit, err := pageOptions(pageProject(ctx, req.Project), "", "", req.Filter, req.Limit)
	if err != nil {
		return BeadPage{}, err
	}
	if err := validatePosition(req.Position); err != nil {
		return BeadPage{}, err
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return BeadPage{}, err
	}
	defer r.Close()
	rules := s.readyRules(ctx, r, s.ontology)
	effective := rules.ontology.effective(req.Project)
	if rules.err != nil {
		return BeadPage{}, rules.err
	}
	if !effective.Edition2Mode() {
		return BeadPage{}, failure(model.CodeUnsupported, "named queues require Format-G Edition-2 mode")
	}
	cat := effective.Edition2G()
	q, ok := cat.Queues[req.Queue]
	if !ok {
		return BeadPage{}, failure("not_found", "queue is not declared")
	}
	if q.Consumers.List == nil {
		return BeadPage{}, failure(model.CodeUnsupported, "queue does not declare a list consumer")
	}
	graph, err := rules.ontology.scanBeads(ctx, r, s.identityVerifier)
	if err != nil {
		return BeadPage{}, err
	}
	now := s.now().UTC()
	eligible, keys, err := s.evaluateGQueueFromGraph(ctx, effective, cat, q, q.Consumers.List, req.Project, req.Scope, req.Filter, nil, nil, graph, nil, now, rules.ontology, nil, false, r)
	if err != nil {
		return BeadPage{}, err
	}
	ids := sortedIDs(eligible)
	sortReadyIDs(ids, keys)
	items := make([]Bead, 0, len(ids))
	for _, id := range ids {
		bead, err := beadValue(eligible[id])
		if err != nil {
			return BeadPage{}, err
		}
		bead.CreatedAt = keys[id].CreatedAt
		items = append(items, bead)
	}
	view := r.Snapshot()
	if view.At == nil {
		return BeadPage{}, failure("internal_error", "queue reader has no snapshot revision")
	}
	return pageResult(items, limit, req.Position, AsOf{Revision: *view.At, Incarnation: view.Incarnation}, false, false)
}

// QueueCount evaluates a named Format-G queue's count consumer (with optional GroupByType).
func (s *Service) QueueCount(ctx context.Context, by model.PrincipalRef, req QueueRequest) (ReadyCount, error) {
	if err := s.admit(ctx, by); err != nil {
		return ReadyCount{}, err
	}
	if strings.TrimSpace(req.Queue) == "" {
		return ReadyCount{}, failure("invalid_params", "queue name is required")
	}
	if _, err := pageOptions(pageProject(ctx, req.Project), "", "", req.Filter, req.Limit); err != nil {
		return ReadyCount{}, err
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return ReadyCount{}, err
	}
	defer r.Close()
	rules := s.readyRules(ctx, r, s.ontology)
	effective := rules.ontology.effective(req.Project)
	if rules.err != nil {
		return ReadyCount{}, rules.err
	}
	if !effective.Edition2Mode() {
		return ReadyCount{}, failure(model.CodeUnsupported, "named queues require Format-G Edition-2 mode")
	}
	cat := effective.Edition2G()
	q, ok := cat.Queues[req.Queue]
	if !ok {
		return ReadyCount{}, failure("not_found", "queue is not declared")
	}
	if q.Consumers.Count == nil {
		return ReadyCount{}, failure(model.CodeUnsupported, "queue does not declare a count consumer")
	}
	graph, err := rules.ontology.scanBeads(ctx, r, s.identityVerifier)
	if err != nil {
		return ReadyCount{}, err
	}
	now := s.now().UTC()
	eligible, _, err := s.evaluateGQueueFromGraph(ctx, effective, cat, q, q.Consumers.Count, req.Project, req.Scope, req.Filter, nil, nil, graph, nil, now, rules.ontology, nil, false, r)
	if err != nil {
		return ReadyCount{}, err
	}
	view := r.Snapshot()
	if view.At == nil {
		return ReadyCount{}, failure("internal_error", "queue reader has no snapshot revision")
	}
	groups := map[string]int{}
	for _, row := range eligible {
		groups[row.doc.Type]++
	}
	return ReadyGroupedResult(AsOf{Revision: *view.At, Incarnation: view.Incarnation}, groups, req.GroupByType), nil
}

// QueueClaim selects the highest-ranked candidate from a named Format-G queue's
// claim consumer and dispatches its declared action through node.transition.
func (s *Service) QueueClaim(ctx context.Context, by model.PrincipalRef, req QueueRequest, meta model.WriteMeta) (*port.WriteOutcome, error) {
	if err := s.admit(ctx, by); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Queue) == "" {
		return nil, failure("invalid_params", "queue name is required")
	}
	if strings.TrimSpace(req.Project) == "" {
		return nil, failure("project_required", "supply a project")
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, err
	}
	rules := s.readyRules(ctx, r, s.ontology)
	effective := rules.ontology.effective(req.Project)
	if rules.err != nil {
		_ = r.Close()
		return nil, rules.err
	}
	if !effective.Edition2Mode() {
		_ = r.Close()
		return nil, failure(model.CodeUnsupported, "named queues require Format-G Edition-2 mode")
	}
	cat := effective.Edition2G()
	q, ok := cat.Queues[req.Queue]
	if !ok {
		_ = r.Close()
		return nil, failure("not_found", "queue is not declared")
	}
	if q.Consumers.Claim == nil || q.Consumers.Claim.Action == "" {
		_ = r.Close()
		return nil, failure(model.CodeUnsupported, "queue does not declare a claim consumer action")
	}
	action := q.Consumers.Claim.Action
	graph, err := rules.ontology.scanBeads(ctx, r, s.identityVerifier)
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	now := s.now().UTC()
	eligible, keys, err := s.evaluateGQueueFromGraph(ctx, effective, cat, q, q.Consumers.Claim, req.Project, req.Scope, req.Filter, nil, nil, graph, nil, now, rules.ontology, nil, false, r)
	_ = r.Close()
	if err != nil {
		return nil, err
	}
	ids := sortedIDs(eligible)
	sortReadyIDs(ids, keys)
	meta.Project = req.Project
	for _, id := range ids {
		out, err := s.TransitionWithOutcome(ctx, by, TransitionRequest{
			ID:     model.RefByID(id, model.Natural64(0)),
			Action: action,
		}, meta)
		if err == nil {
			return &out, nil
		}
		if !claimNextRace(err) {
			return nil, err
		}
	}
	return nil, nil
}
