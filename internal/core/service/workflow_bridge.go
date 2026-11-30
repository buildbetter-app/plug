package service

import (
	"context"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// workflowBlockerResolver lazily binds every durable endpoint and waits-for
// predicate to one pinned core graph. Publishing workflow state additionally
// checks that graph's head inside the host checkpoint transaction.
func (s *Service) workflowBlockerResolver(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) workflowplugin.BlockerResolver {
	return &workflowCoreResolver{service: s, principal: by}
}

// workflowBlockerResolverForGraph binds workflow durable-target checks to the
// exact core reader used to build a combined ready page. The provider may call
// this resolver while holding its checkpoint read lock; it must never open a
// second core reader for the same page.
func (s *Service) workflowBlockerResolverForGraph(ctx context.Context, by model.PrincipalRef, r driver.Reader, graph map[string]storedBead, rules *readyRules) (*workflowCoreResolver, error) {
	view := r.Snapshot()
	if view.At == nil || view.Incarnation == "" {
		return nil, failure("internal_error", "ready reader has no snapshot binding")
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return nil, mapped(err)
	}
	if meta.Incarnation != view.Incarnation {
		return nil, mapped(driver.ErrIncarnationChanged{From: view.Incarnation, To: meta.Incarnation})
	}
	if meta.Head.String() != view.At.String() {
		return nil, errReadyHeadChanged
	}
	return &workflowCoreResolver{
		service:    s,
		principal:  by,
		graph:      graph,
		reader:     r,
		readyRules: rules,
		head:       driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: view.Incarnation, Head: *view.At},
	}, nil
}

type workflowCoreResolver struct {
	service       *Service
	principal     model.PrincipalRef
	graph         map[string]storedBead
	head          driver.CoreSnapshotExpectation
	reader        driver.Reader
	guardOntology map[string]ontology.Effective
	readyRules    *readyRules
}

func (r *workflowCoreResolver) CheckpointHead() (driver.CoreSnapshotExpectation, bool) {
	return r.head, r.head.StoreID != ""
}

// openReader uses the same core view for the ontology and any ordinary blocker
// facts, irrespective of which the provider observes first.
func (r *workflowCoreResolver) openReader(ctx context.Context, by model.PrincipalRef) (driver.Reader, error) {
	if r.head.StoreID != "" {
		return r.service.reader(ctx, by, &AsOf{Revision: r.head.Head, Incarnation: r.head.Incarnation})
	}
	return r.service.reader(ctx, by, nil)
}

func (r *workflowCoreResolver) workflowOntology(ctx context.Context, project string) (ontology.Effective, error) {
	if r.readyRules != nil {
		effective := r.readyRules.ontology.effective(project)
		return effective, r.readyRules.err
	}
	s := r.service
	var empty ontology.Effective
	if s.workflowOntologySource == nil {
		return s.ontology.effective(project), nil
	}
	if effective, ok := r.guardOntology[project]; ok {
		return effective, nil
	}
	reader := r.reader
	if reader == nil {
		var err error
		reader, err = r.openReader(ctx, r.principal)
		if err != nil {
			return empty, err
		}
		defer reader.Close()
	}
	at := reader.Snapshot()
	if at.At == nil {
		return empty, failure("unsupported", "workflow ontology requires a pinned core revision")
	}
	if r.head.StoreID == "" {
		meta, err := s.store.Meta(ctx)
		if err != nil {
			return empty, mapped(err)
		}
		if meta.Incarnation != at.Incarnation {
			return empty, mapped(driver.ErrIncarnationChanged{From: at.Incarnation, To: meta.Incarnation})
		}
		r.head = driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: at.Incarnation, Head: *at.At}
	}
	// The native import locator is installed before the first core record.
	// Only an empty store can stand in for an absent historical source. The
	// pinned Head also fences a concurrent first import or migration.
	row, err := readOntologySource(ctx, reader, s.workflowOntologySource, project)
	if err != nil {
		return empty, err
	}
	var effective ontology.Effective
	if row == nil {
		effective = s.ontology.effective(project)
		if !at.At.IsZero() || !effective.LegacyContract() {
			return empty, failure("unsupported", "workflow ontology source is unavailable")
		}
	} else {
		snapshot, err := s.compiledOntology(ctx, reader, row)
		if err != nil {
			return empty, err
		}
		effective = snapshot.Effective(project)
	}
	if r.guardOntology == nil {
		r.guardOntology = make(map[string]ontology.Effective)
	}
	r.guardOntology[project] = effective
	return effective, nil
}

func (r *workflowCoreResolver) WorkflowItemReady(ctx context.Context, item workflowplugin.ItemView) (bool, error) {
	e, err := r.workflowOntology(ctx, item.Project)
	if err != nil {
		return false, err
	}
	if e.LegacyContract() {
		return true, nil
	}
	if r.service.workflowOntologySource == nil {
		return false, nil
	}
	return workflowTransition(e, item, ontology.Claim, r.permissionRequired()) == nil, nil
}

func (r *workflowCoreResolver) permissionRequired() bool {
	s := r.service
	// A dynamic authority cannot be sampled outside the checkpoint CAS. Its
	// presence therefore requires the same tracked observation as a fixed one.
	return s.workflowPermissionConfigured || s.ontology.permissionConfigured || s.authorizationInstalled != nil
}

func (r *workflowCoreResolver) CheckWorkflowLifecycle(ctx context.Context, project, method string, item *workflowplugin.ItemView) error {
	e, err := r.workflowOntology(ctx, project)
	if err != nil || e.LegacyContract() {
		return err
	}
	if r.service.workflowOntologySource == nil {
		return failure("unsupported", "workflow publication requires a durable marked ontology source")
	}
	if item == nil {
		return failure("unsupported", "marked workflow claimNext requires a joint terminal readiness proof")
	}
	slot := ontology.Claim
	if method == "bead.close" {
		slot = ontology.Close
	}
	return workflowTransition(e, *item, slot, r.permissionRequired())
}

// The provider owns three internal states. Interpret each through the type's
// compiled workflow before evaluating ordinary field and transition guards.
func workflowTransition(e ontology.Effective, item workflowplugin.ItemView, slot ontology.Slot, authz bool) error {
	var status string
	var ok bool
	switch item.Status {
	case "open":
		status, ok = e.InitialStatus(item.Type)
	case "claimed":
		status, ok = e.SlotStatus(item.Type, ontology.Claim)
	case "closed":
		status, ok = e.SlotStatus(item.Type, ontology.Close)
	}
	if !ok {
		return failure("unsupported", "provider status has no corresponding ontology slot")
	}
	if slot == ontology.Claim && !e.ReadyEligible(item.Type, status) {
		return failure("ontology_guard_failed", "workflow item is not eligible for claim")
	}
	row := ontology.BeadState{ID: item.ID, Type: item.Type, Project: item.Project, Status: status, Fields: workflowBead(item).Fields}
	// The provider checked blockers on this checkpoint, with any core blockers
	// fenced at the same head. Missing child, permission, evidence or gate
	// observations deliberately retain the ontology evaluator's refusal.
	noBlockers := item.Status != "closed"
	facts := ontology.GuardFacts{NoOpenBlockers: &noBlockers, AuthzInstalled: authz}
	_, violations := ontology.Transition(e, row, slot, facts)
	return violationsError(violations)
}

func (r *workflowCoreResolver) IsBlocked(ctx context.Context, principal model.PrincipalRef, _ model.WriteMeta, target model.Ref, kind string, metadata *model.LinkMetadata) (bool, error) {
	graphOntology := r.service.ontology
	var sourceErr error
	if r.readyRules != nil {
		graphOntology = r.readyRules.ontology
	} else if r.service.workflowOntologySource != nil {
		// Hierarchy and waits-for may visit more than one project. Each lookup
		// must use this observation's core revision, including recursive ones.
		graphOntology = NewOntology(func(project string) ontology.Effective {
			if sourceErr != nil {
				return ontology.Effective{}
			}
			var effective ontology.Effective
			effective, sourceErr = r.workflowOntology(ctx, project)
			return effective
		}, WithOntologyClock(graphOntology.now))
	}
	if r.graph == nil {
		if principal.Kind == "" {
			principal = r.principal
		}
		reader := r.reader
		if reader == nil {
			var err error
			reader, err = r.openReader(ctx, principal)
			if err != nil {
				return true, err
			}
			r.reader = reader
			defer func() { r.reader = nil; reader.Close() }()
		}
		graph, err := graphOntology.scanBeads(ctx, reader, r.service.identityVerifier)
		if sourceErr != nil {
			return true, sourceErr
		}
		if err != nil {
			return true, err
		}
		snapshot := reader.Snapshot()
		meta, err := r.service.store.Meta(ctx)
		if err != nil {
			return true, mapped(err)
		}
		if snapshot.Incarnation != meta.Incarnation {
			return true, mapped(driver.ErrIncarnationChanged{From: snapshot.Incarnation, To: meta.Incarnation})
		}
		r.head = driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: snapshot.Incarnation, Head: *snapshot.At}
		r.graph = graph
	}
	row, ok := r.graph[target.ID]
	if !ok || !target.IsID() || !target.Branch.IsZero() {
		return true, nil
	}
	effective := graphOntology.effective(row.doc.Project)
	status := state(row.doc).Status
	satisfied := false
	switch kind {
	case "blocks":
		satisfied = effective.SatisfiesBlocks(status)
	case "conditional-blocks":
		satisfied = effective.SatisfiesConditionalBlocks(status)
	case "parent-child":
		category, known := effective.Category(status)
		satisfied = known && category != "backlog"
		if satisfied {
			var err error
			satisfied, err = graphOntology.readyDependencies(row.doc, r.graph)
			if err != nil {
				return false, err
			}
		}
	case "waits-for":
		link := pipeline.Link{To: target, Kind: kind, Metadata: metadata}
		satisfied = graphOntology.waitsForSatisfied(link, row, r.graph)
	default:
		return false, nil
	}
	if sourceErr != nil {
		return true, sourceErr
	}
	if r.readyRules != nil && r.readyRules.err != nil {
		return true, r.readyRules.err
	}
	return !satisfied, nil
}

// validateWorkflowEndpoints rejects absent or cross-project ordinary endpoints
// before any provider CAS. Workflow endpoint ownership is checked by Provider.
func (s *Service) validateWorkflowEndpoints(ctx context.Context, by model.PrincipalRef, project string, refs ...model.Ref) error {
	var ordinary []model.Ref
	for _, ref := range refs {
		if workflowRef(ref) {
			continue
		}
		if err := namedRef(ref); err != nil {
			return err
		}
		ordinary = append(ordinary, ref)
	}
	if len(ordinary) == 0 {
		return nil
	}
	reader, err := s.reader(ctx, by, nil)
	if err != nil {
		return err
	}
	defer reader.Close()
	graph, err := s.ontology.scanBeads(ctx, reader, s.identityVerifier)
	if err != nil {
		return err
	}
	for _, ref := range ordinary {
		row, ok := graph[ref.ID]
		if !ok {
			return failure("not_found", "workflow ordinary endpoint was not found")
		}
		if row.doc.Project != project {
			return failure("forbidden", "workflow ordinary endpoint is outside the project")
		}
	}
	return nil
}

func workflowAuxiliaryRefs(parent *model.Ref, links []workflowplugin.RelationSpec) []model.Ref {
	refs := make([]model.Ref, 0, len(links)+1)
	if parent != nil {
		refs = append(refs, *parent)
	}
	for _, link := range links {
		refs = append(refs, link.To)
	}
	return refs
}
func workflowUpdateRefs(fields map[string]any) ([]model.Ref, error) {
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, failure("invalid_params", "invalid workflow fields")
	}
	var aux struct {
		Parent *model.Ref                    `json:"parent"`
		Links  []workflowplugin.RelationSpec `json:"links"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return nil, failure("invalid_params", "invalid workflow auxiliary fields")
	}
	return workflowAuxiliaryRefs(aux.Parent, aux.Links), nil
}

// workflowWriteGuard runs only on a receipt miss, after ordinary pre-image
// authorization. Its checkpoint expectation joins the writer's tracked reads.
func (s *Service) workflowWriteGuard(ctx context.Context, proposal port.ProposedChange) (driver.CheckpointExpectation, error) {
	ids := []string{}
	for _, change := range proposal.Changes {
		if change.Resource.Kind != "bead" || !hasDocument(change.Before) {
			continue
		}
		if proposal.Meta.Method == "bead.claim" || proposal.Meta.Method == "bead.claimNext" || proposal.Meta.Method == "bead.close" || proposal.Meta.Method == "tx.apply" && change.Op.Kind == model.OpClose {
			ids = append(ids, change.Resource.Ref.ID)
		}
	}
	if len(ids) == 0 {
		return driver.CheckpointExpectation{}, nil
	}
	if proposal.Meta.Method == "bead.claim" || proposal.Meta.Method == "bead.claimNext" {
		// The existing guard API carries the Writer's exact base revision.
		// Its ontology graph read already tracks graph/blocking at this base,
		// so both that sentinel and the checkpoint expectation fence publish.
		reader, err := s.reader(ctx, proposal.Principal, &AsOf{Revision: proposal.BaseRevision})
		if err != nil {
			return driver.CheckpointExpectation{}, err
		}
		defer reader.Close()
		rules := s.readyRules(ctx, reader, s.ontology)
		graph, err := rules.ontology.scanBeads(ctx, reader, s.identityVerifier)
		if rules.err != nil {
			return driver.CheckpointExpectation{}, rules.err
		}
		if err != nil {
			return driver.CheckpointExpectation{}, err
		}
		resolver := &workflowCoreResolver{service: s, principal: proposal.Principal, graph: graph, reader: reader, readyRules: rules}
		providerMeta := proposal.Meta
		if scope := proposal.Meta.Scope; scope != nil {
			// The Writer uses only Scope, but the provider's owner comparisons
			// still require its private partition at this same base revision.
			providerMeta.Project, err = s.WorkflowPartitionAt(ctx, reader, *scope)
			if err != nil {
				return driver.CheckpointExpectation{}, err
			}
		}
		facts, expectation, err := s.workflowProvider().OrdinaryParentSnapshot(ctx, proposal.Principal, sortedIDs(graph), providerMeta, resolver)
		if err != nil {
			return driver.CheckpointExpectation{}, err
		}
		lookup := func(id string) (workflowplugin.OrdinaryParentFact, error) { return facts[id], nil }
		for _, id := range ids {
			blocked, err := resolver.mixedParentBlocked(ctx, model.RefByID(id, model.Natural64(0)), lookup)
			if err != nil {
				return driver.CheckpointExpectation{}, err
			}
			if blocked {
				return driver.CheckpointExpectation{}, failure("ontology_guard_failed", "an active workflow parent or dependency is not satisfied")
			}
		}
		return expectation, nil
	}
	blocked, children, expectation, err := s.workflowProvider().OrdinaryCloseSnapshot(ctx, proposal.Principal, ids, proposal.Meta)
	if err != nil {
		return driver.CheckpointExpectation{}, err
	}
	setWorkflowCloseFacts(ctx, children)
	for _, id := range ids {
		if blocked[id] {
			return driver.CheckpointExpectation{}, failure("ontology_guard_failed", "an active workflow dependency is not satisfied")
		}
	}
	return expectation, nil
}

func (r *workflowCoreResolver) IsParentBlocked(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, parent model.Ref, mixed func(string) (workflowplugin.OrdinaryParentFact, error)) (bool, error) {
	blocked, err := r.IsBlocked(ctx, by, meta, parent, "parent-child", nil)
	if err != nil || blocked {
		return blocked, err
	}
	return r.mixedParentBlocked(ctx, parent, func(id string) (workflowplugin.OrdinaryParentFact, error) {
		if row, exists := r.graph[id]; !exists || meta.Project != "" && row.doc.Project != meta.Project {
			return workflowplugin.OrdinaryParentFact{Blocked: true}, nil
		}
		return mixed(id)
	})
}

func (r *workflowCoreResolver) mixedParentBlocked(ctx context.Context, parent model.Ref, mixed func(string) (workflowplugin.OrdinaryParentFact, error)) (bool, error) {
	seen := map[string]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		if !parent.IsID() || !parent.Branch.IsZero() || seen[parent.ID] {
			return true, nil
		}
		seen[parent.ID] = true
		row, exists := r.graph[parent.ID]
		if !exists {
			return true, nil
		}
		next, err := pipeline.HierarchyParent(row.doc)
		if err != nil {
			return true, err
		}
		fact, err := mixed(parent.ID)
		if err != nil {
			return true, err
		}
		if fact.Parent != nil && next != nil && *fact.Parent != *next {
			return true, failure("internal_error", "conflicting persisted mixed hierarchy parents")
		}
		if fact.Blocked {
			return true, nil
		}
		if next == nil {
			return false, nil
		}
		parent = *next
	}
}
