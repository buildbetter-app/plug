package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

func coreReadRef(ref model.Ref) error {
	if err := ref.Validate(); err != nil || !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
		return failure("invalid_params", "point reads require a nonempty ID on the main branch")
	}
	if strings.HasPrefix(ref.ID, "workflow:") {
		return validateWorkflowRef(ref)
	}
	return nil
}

func cloneMap(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	copy := make(map[string]any, len(value))
	for key, item := range value {
		copy[key] = item
	}
	return copy
}

func (s *Service) Get(ctx context.Context, by model.PrincipalRef, req GetRequest) (GetResult, error) {
	if _, marked := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller); marked {
		current, err := s.reader(ctx, by, nil)
		if err != nil {
			return GetResult{}, err
		}
		// A current grant can authorize retained content after its owner was
		// deleted. Existence of the selected version is checked by get.
		err = s.authorizeNodeReference(ctx, by, current, req.ID)
		current.Close()
		if err != nil {
			return GetResult{}, err
		}
	}
	read, closeRead := s.nodeRelationAccess(ctx, by)
	defer closeRead()
	result, err := s.get(ctx, by, req)
	if err != nil {
		return GetResult{}, err
	}
	if err := result.Bead.projectNodeRelations(read); err != nil {
		return GetResult{}, err
	}
	if MarkedNodeRequest(ctx) {
		access := read.actorRead(result.Bead.Project)
		for i := range result.Comments {
			result.Comments[i].Principal, _, err = result.Comments[i].Principal.ProjectNodeRefs(access)
			if err != nil {
				return GetResult{}, err
			}
		}
		if lease := result.Lease; lease != nil {
			lease.Principal, _, err = lease.Principal.ProjectNodeRefs(access)
			if err != nil {
				return GetResult{}, err
			}
		}
	}
	return result, nil
}

// PresenceDeliveryRecheck authenticates the ledger even when an embedded host
// omitted the node-reference adapter. A marked store requires an explicit
// point-read policy before collaboration may expose its resources.
func (s *Service) PresenceDeliveryRecheck(ctx context.Context) (bool, error) {
	marked, err := s.nodeIdentityEnabled(ctx)
	if err == nil && marked && s.nodeReadAccess == nil {
		return false, failure("authz_unavailable", "current presence node authorization is unavailable")
	}
	return marked, err
}

// CheckPresenceProject verifies the legacy session partition against the current
// certified scope and, for a resource read, its current membership and grant.
// It returns only the sealed name that the collaboration policy can consume.
func (s *Service) CheckPresenceProject(ctx context.Context, by model.PrincipalRef, project string, ref model.Ref) (string, error) {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return "", err
	}
	defer current.Close()
	absent := failure("not_found", "presence resource was not found")
	if ref.ID != "" {
		if err := s.authorizeNodeReference(ctx, by, current, ref); err != nil {
			return "", err
		}
	}
	view, err := scopemigration.PolicyAt(ctx, s.store, current)
	if err != nil {
		return "", mapped(err)
	}
	if view == nil {
		return "", failure("authz_unavailable", "current scope policy is unavailable")
	}
	if project == "" {
		// A session without a partition may acquire one only from a unique
		// governing scope. Multiple memberships cannot guess the session's scope.
		if ref.ID == "" {
			return "", absent
		}
		member, err := view.Member(ctx, ref.ID, nil)
		if err != nil {
			return "", mapped(err)
		}
		target, ok := view.SourceScope(member.Overlay)
		if !ok || target.ID != member.Scope.ID {
			return "", absent
		}
		project = member.Overlay
	}
	target, ok := view.SourceScope(project)
	if !ok {
		return "", absent
	}
	if err := s.authorizeNodeReference(ctx, by, current, model.RefByID(target.ID, "0")); err != nil {
		return "", err
	}
	governing, err := view.Member(ctx, target.ID, nil)
	if err != nil {
		return "", mapped(err)
	}
	for _, key := range view.Ontology.Effective(governing.Overlay).ScopeTypesForNode(target.Type) {
		selector := model.ScopeSelector{Type: key, ID: target.ID}
		if ref.ID == "" || ref.ID == target.ID {
			_, err = view.Target(ctx, selector)
		} else {
			_, err = view.Member(ctx, ref.ID, &selector)
		}
		switch {
		case err == nil:
			return project, nil
		case errors.Is(err, scopeclosure.ErrInvalid), errors.Is(err, scopeclosure.ErrNotMember):
			continue
		default:
			return "", mapped(err)
		}
	}
	return "", absent
}

func (b *Bead) projectNodeRelations(read HistoryLinkAccess) error {
	if read == nil || b.Parent == "" && len(b.Links) == 0 {
		return nil
	}
	return b.ProjectRelationEndpoints(func(ref model.Ref) (bool, error) { return read(b.Project, ref) })
}

func (s *Service) get(ctx context.Context, by model.PrincipalRef, req GetRequest) (GetResult, error) {
	resolved, _, err := s.ResolveSourceAddress(ctx, by, req.Project, req.ID)
	if err != nil {
		return GetResult{}, err
	}
	req.ID = resolved
	if workflowRef(req.ID) {
		if err := validateWorkflowRef(req.ID); err != nil && !s.knownSourceWorkflowRef(req.Project, req.ID) {
			return GetResult{}, err
		}
		if s.workflowProvider() != nil {
			item, err := s.workflowProvider().GetWithResolver(ctx, by, req.ID, workflowMeta(by, "bead.get", req.Project, req.Agent), s.workflowBlockerResolver(ctx, by, workflowMeta(by, "bead.get", req.Project, req.Agent)))
			if err == nil {
				if req.AsOf != nil {
					return GetResult{}, failure("invalid_params", "workflow items have no historical asOf view")
				}
				return s.workflowGetResult(ctx, by, item)
			}
			var typed *model.Error
			if !errors.As(err, &typed) || typed.Data.Code != "not_found" {
				return GetResult{}, err
			}
			if s.knownSourceWorkflowRef(req.Project, req.ID) {
				return GetResult{}, err
			}
		}
	}
	if err := coreReadRef(req.ID); err != nil {
		return GetResult{}, err
	}
	r, err := s.reader(ctx, by, req.AsOf)
	if err != nil {
		return GetResult{}, err
	}
	defer r.Close()
	rows, err := r.Get(ctx, []model.Ref{req.ID})
	if err != nil {
		return GetResult{}, mapped(err)
	}
	if len(rows) == 0 || rows[0].Kind != "bead" {
		return GetResult{}, failure("not_found", "bead was not found")
	}
	decode := s.beadReadDecoder(ctx, r, req.AsOf != nil)
	doc, err := decode(rows[0])
	if err != nil {
		return GetResult{}, err
	}
	bead, err := beadValue(storedBead{rows[0], doc})
	if err != nil {
		return GetResult{}, err
	}
	result := GetResult{Bead: bead, Attachments: doc.Attachments}
	if s.workflowProvider() != nil && req.AsOf == nil {
		links, err := s.workflowProvider().Relations(ctx, by, req.ID, workflowMeta(by, "bead.get", req.Project, req.Agent))
		if err != nil {
			return GetResult{}, err
		}
		result.Bead.Links = append(result.Bead.Links, links...)
		// These visible relations come from the actual checkpoint index. The
		// ordinary row remains in its own graph without a shadow parent row.
		for _, relation := range links {
			if relation.From != req.ID.ID || relation.Kind != "parent-child" {
				continue
			}
			if err := validateWorkflowRef(relation.To); err != nil {
				return GetResult{}, failure("internal_error", "invalid persisted mixed hierarchy parent")
			}
			if result.Bead.Parent != "" && result.Bead.Parent != relation.To.ID {
				return GetResult{}, failure("internal_error", "conflicting persisted mixed hierarchy parents")
			}
			result.Bead.Parent = relation.To.ID
		}
		blocked, err := s.workflowProvider().OrdinaryBlocked(ctx, by, []string{req.ID.ID}, workflowMeta(by, "bead.get", doc.Project, req.Agent))
		if err != nil {
			return GetResult{}, err
		}
		result.Bead.Blocked = result.Bead.Blocked || blocked[req.ID.ID]
	}
	if len(doc.Comments) != 0 {
		result.Comments = make([]Comment, len(doc.Comments))
		for i, comment := range doc.Comments {
			principal, err := clonePrincipalValue(comment.Principal)
			if err != nil {
				return GetResult{}, failure("internal_error", "invalid persisted comment actor")
			}
			value := Comment{Body: comment.Body, Principal: principal, Time: comment.Time, Origin: comment.Origin, SourceAuthor: comment.SourceAuthor}
			if comment.SourceTime != nil {
				at := *comment.SourceTime
				value.SourceTime = &at
			}
			result.Comments[i] = value
		}
	}
	if doc.Lease != nil {
		lease, err := s.effectiveLease(ctx, doc.ID, doc.Lease)
		if err != nil {
			return GetResult{}, err
		}
		ttl, err := durationMS(lease.TtlMs)
		if err != nil {
			return GetResult{}, err
		}
		result.Lease = &Lease{Principal: lease.Principal, Agent: lease.Agent, ExpiresAt: lease.ExpiresAt, TTL: ttl, Epoch: lease.Epoch}
	}
	if err := s.admit(ctx, by); err != nil {
		return GetResult{}, err
	}
	return result, nil
}

// filter.priority belongs to the historical Beads selector. A marked ledger
// may use the same spelling for an unrelated field of any declared type.
func (s *Service) validateLegacyFilter(project string, filter *Filter) error {
	if filter == nil || filter.Priority == nil {
		return nil
	}
	return checkLegacyFilter(s.ontology.effective(project), filter)
}

func checkLegacyFilter(effective ontology.Effective, filter *Filter) error {
	if filter != nil && filter.Priority != nil && !effective.LegacyContract() {
		return failure("invalid_params", "filter.priority is only available on a pre-migration Beads source")
	}
	return nil
}

func (s *Service) pageOptions(project, viewID, cursor string, filter *Filter, limit int) (int, error) {
	if err := s.validateLegacyFilter(project, filter); err != nil {
		return 0, err
	}
	return pageOptions(project, viewID, cursor, filter, limit)
}

func pageOptions(project, viewID, cursor string, filter *Filter, limit int) (int, error) {
	if strings.TrimSpace(project) == "" {
		return 0, failure("project_required", "supply a project")
	}
	if cursor != "" {
		return 0, failure("cursor_invalid", "RPC must validate the opaque cursor before passing a domain page position")
	}
	if viewID != "" || (filter != nil && (filter.Query != "" || filter.ViewID != "" || len(filter.Events) != 0)) {
		return 0, failure("invalid_params", "views, query strings and event filters are not supported by this slice")
	}
	if filter != nil && filter.Priority != nil && (*filter.Priority < 0 || *filter.Priority > 4) {
		return 0, failure("invalid_params", "filter.priority must be between 0 and 4")
	}
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 1000 {
		return 0, failure("invalid_params", "limit must be between 1 and 1000")
	}
	return limit, nil
}

func pageProject(ctx context.Context, project string) string {
	if scope := model.ScopeFromContext(ctx); project == "" && scope != nil {
		return scope.ID
	}
	return project
}

// For an already selected typed scope the membership edges supply the
// partition. Historical unscoped requests still use the stored project.
func matchesFilterSurface(row storedBead, project string, scope *ScopeSelector, filter *Filter, ready bool) bool {
	if scope == nil && row.doc.Project != project {
		return false
	}
	if filter == nil {
		return true
	}
	if !matchesSelectionFields(row.doc.Type, row.doc.Labels, row.doc.Lease != nil, filter, ready) {
		return false
	}
	if filter.Priority != nil {
		p, err := priority(row.doc)
		if err != nil || p != *filter.Priority {
			return false
		}
	}
	return (len(filter.Types) == 0 || slices.Contains(filter.Types, row.doc.Type)) &&
		(len(filter.Resources) == 0 || slices.Contains(filter.Resources, row.doc.ID))
}

func pageResult(items []Bead, limit int, position *PagePosition, asOf AsOf, pinned, restartOnRevision bool) (BeadPage, error) {
	offset := 0
	if position != nil {
		if position.AsOf.Incarnation != asOf.Incarnation {
			return BeadPage{}, mapped(driver.ErrIncarnationChanged{From: position.AsOf.Incarnation, To: asOf.Incarnation})
		}
		if position.Offset < 0 || (pinned && (position.Offset > len(items) || position.AsOf.Revision.String() != asOf.Revision.String())) {
			return BeadPage{}, failure("cursor_invalid", "page position does not match the snapshot")
		}
		// ClaimNext pages are ordered candidates from a live snapshot. If a
		// fresh snapshot changed the revision, restart at the beginning rather
		// than applying an offset from the old candidate ordering.
		if !restartOnRevision || pinned || position.AsOf.Revision.String() == asOf.Revision.String() {
			offset = position.Offset
		}
	}
	end := offset + limit
	if end < offset || end > len(items) {
		end = len(items)
	}
	// A live list may shrink below its previous cutoff. Its tail is then an
	// empty page, while snapshot history retains strict position validation.
	page := BeadPage{Items: items[min(offset, len(items)):end], AsOf: asOf}
	if end < len(items) {
		page.Next = &PagePosition{Offset: end, AsOf: asOf}
	}
	return page, nil
}

func validatePosition(position *PagePosition) error {
	if position != nil && (position.Offset < 0 || position.AsOf.Incarnation == "" || position.AsOf.Revision.Validate() != nil) {
		return failure("cursor_invalid", "invalid domain page position")
	}
	return nil
}

// A trusted guarded continuation holds the graph selected by its first page.
type readyGraphSelection struct {
	owner           *Service
	image           *retainedReadyGraph
	scopeCommitment string
	scopeMembers    map[string]bool
}

// A Service belongs to one store. A read-only graph may be shared across
// requests only for the same view and the same protected sources observed
// while validating its rows. Providers, grants, leases and decisions are
// evaluated separately on every request.
type retainedReadyGraph struct {
	asOf            AsOf
	graph           map[string]storedBead
	sources         map[string]readySourceVersion
	scopeCommitment string
	scopeMembers    map[string]bool
}

func (g *retainedReadyGraph) matches(rules *readyRules, asOf AsOf) bool {
	if g == nil || g.asOf != asOf {
		return false
	}
	for project, version := range g.sources {
		rules.ontology.effective(project) // verify the certificate on this request's reader
		if rules.err != nil || rules.sources[project] != version {
			return false
		}
	}
	return true
}

func (rules *readyRules) canRetain(project string) bool {
	if rules.sources == nil {
		return false
	}
	effective := rules.ontology.effective(project)
	return !effective.LegacyContract() && effective.RequiresScopeCoverage()
}

func retainableReadyGraph(graph map[string]storedBead) bool {
	// Bound both retained object count and source bytes, independently of the
	// number of readers or selectors. Large graphs use the ordinary scan.
	const maxBytes = 32 << 20
	if len(graph) > 100000 {
		return false
	}
	total := 0
	for _, row := range graph {
		if len(row.record.Body) > maxBytes-total {
			return false
		}
		total += len(row.record.Body)
	}
	return true
}

// A retained graph was validated at this exact content revision, but the
// receipt retention floor may have moved since then. Recheck availability
// before publishing the cached rows.
func (s *Service) retainedReadyRows(ctx context.Context, r driver.Reader, image *retainedReadyGraph) (map[string]storedBead, error) {
	if len(image.graph) != 0 {
		if _, err := s.identityVerifier.Epoch(ctx, r); err != nil {
			return nil, mapped(err)
		}
	}
	return image.graph, nil
}

func (s *Service) readReadyGraph(ctx context.Context, req ReadyRequest, r driver.Reader, rules *readyRules) (map[string]storedBead, error) {
	if req.Scope != nil {
		if req.readyGraph == nil {
			return nil, failure("internal_error", "typed scope ready read is missing its selection binding")
		}
		selection := req.readyGraph
		view := r.Snapshot()
		if selection.owner != s || view.At == nil {
			return nil, failure("cursor_invalid", "invalid typed scope ready source")
		}
		asOf := AsOf{Revision: *view.At, Incarnation: view.Incarnation}
		if selection.image != nil {
			if selection.image.asOf != asOf {
				return nil, failure("cursor_invalid", "typed scope source changed while collecting candidates; restart paging")
			}
			selection.scopeCommitment = selection.image.scopeCommitment
			selection.scopeMembers = selection.image.scopeMembers
			return selection.image.graph, nil
		}
		selected, err := s.selectScope(ctx, r, req.Project, req.Scope, req.ScopeBudget, false)
		if err != nil {
			return nil, err
		}
		graph, err := s.expandScopeDependencies(ctx, r, selected.Rows, req.ScopeBudget, false)
		if err != nil {
			return nil, err
		}
		selection.scopeCommitment = selected.Commitment
		selection.scopeMembers = selected.MemberIDs
		selection.image = &retainedReadyGraph{asOf: asOf, graph: graph, scopeCommitment: selected.Commitment, scopeMembers: selection.scopeMembers}
		return graph, nil
	}
	if !req.readySourceBinding || req.readyGraph == nil {
		return rules.ontology.scanBeads(ctx, r, s.identityVerifier)
	}
	selection := req.readyGraph
	view := r.Snapshot()
	if selection.owner != s || view.At == nil {
		return nil, failure("cursor_invalid", "invalid guarded ready source")
	}
	asOf := AsOf{Revision: *view.At, Incarnation: view.Incarnation}
	if selection.image != nil {
		if !selection.image.matches(rules, asOf) {
			if rules.err != nil {
				return nil, rules.err
			}
			return nil, failure("cursor_invalid", "durable ready source changed while collecting candidates; restart paging")
		}
		selection.scopeCommitment = selection.image.scopeCommitment
		return s.retainedReadyRows(ctx, r, selection.image)
	}
	cacheable := rules.canRetain(req.Project) && view.Branch.IsZero()
	if rules.err != nil {
		return nil, rules.err
	}
	if cacheable {
		retained := s.guardedReadyCache.Load()
		if retained.matches(rules, asOf) {
			selection.image = retained
			return s.retainedReadyRows(ctx, r, retained)
		}
		if rules.err != nil {
			return nil, rules.err
		}
	}
	scan := rules.ontology.scanBeads
	if cacheable {
		scan = rules.ontology.scanGuardedBeads
	}
	graph, err := scan(ctx, r, s.identityVerifier)
	if err != nil {
		return nil, err
	}
	if rules.err != nil {
		return nil, rules.err
	}
	selection.image = &retainedReadyGraph{asOf: asOf, graph: graph}
	if cacheable && retainableReadyGraph(graph) {
		selection.image.sources = maps.Clone(rules.sources)
		s.guardedReadyCache.Store(selection.image)
	}
	return graph, nil
}

func (s *Service) readyItems(ctx context.Context, by model.PrincipalRef, req ReadyRequest, r driver.Reader, rules *readyRules) ([]Bead, map[string]readyOrderKey, error) {
	graph, err := s.readReadyGraph(ctx, req, r, rules)
	if err != nil {
		return nil, nil, err
	}
	graphIDs := sortedIDs(graph)
	workflowBlocked := map[string]bool{}
	if s.workflowProvider() != nil {
		resolver := &workflowCoreResolver{service: s, principal: by, graph: graph, reader: r, readyRules: rules}
		facts, _, err := s.workflowProvider().OrdinaryParentSnapshot(ctx, by, graphIDs, workflowMeta(by, "bead.ready", req.Project, req.Agent), resolver)
		if err != nil {
			return nil, nil, err
		}
		lookup := func(id string) (workflowplugin.OrdinaryParentFact, error) { return facts[id], nil }
		for _, id := range graphIDs {
			blocked, err := resolver.mixedParentBlocked(ctx, model.RefByID(id, model.Natural64(0)), lookup)
			if err != nil {
				return nil, nil, err
			}
			workflowBlocked[id] = blocked
		}
	}
	return s.readyItemsFromGraph(ctx, by, req, r, graph, workflowBlocked, s.now().UTC(), rules)
}

// readyItemsFromGraph evaluates durable membership and ordering against the
// supplied core reader and provider blocker facts. Combined reads use this
// path after collecting both facts from one provider checkpoint, so no later
// eligibility call can silently observe a different plane.
func (s *Service) readyItemsFromGraph(ctx context.Context, by model.PrincipalRef, req ReadyRequest, r driver.Reader, graph map[string]storedBead, workflowBlocked map[string]bool, now time.Time, rules *readyRules) ([]Bead, map[string]readyOrderKey, error) {
	if eff := rules.ontology.effective(req.Project); eff.Edition2Mode() && eff.GCompatibility() == nil {
		return s.readyQueueItemsFromGraph(ctx, by, req, r, graph, workflowBlocked, now, rules)
	}
	stored, err := loadReadySortKeys(ctx, r, rules.ontology.effective(req.Project))
	if err != nil {
		return nil, nil, err
	}
	eligible, keys, err := s.readyCandidateKeysFromGraph(ctx, by, req, r, graph, workflowBlocked, now, rules, stored)
	if err != nil {
		return nil, nil, err
	}
	shared := req.readyGraph != nil && req.readyGraph.image != nil && req.readyGraph.image.sources != nil
	ids := sortedIDs(eligible)
	sortReadyIDs(ids, keys)
	items := make([]Bead, 0, len(ids))
	for _, id := range ids {
		row := eligible[id]
		bead, err := readyBeadValue(row, shared)
		if err != nil {
			return nil, nil, err
		}
		key := keys[id]
		bead.CreatedAt = key.CreatedAt
		if key.declared == nil {
			bead.LegacyReadyRank = &key.sourceRank
		}
		items = append(items, bead)
	}
	return items, keys, nil
}

func (s *Service) readyCandidateKeysFromGraph(ctx context.Context, by model.PrincipalRef, req ReadyRequest, r driver.Reader, graph map[string]storedBead, workflowBlocked map[string]bool, now time.Time, rules *readyRules, stored map[string]pipeline.ReadySortKey) (map[string]storedBead, map[string]readyOrderKey, error) {
	parents, err := s.parentFilter(ctx, r, req.Filter, true)
	if err != nil {
		return nil, nil, err
	}
	shared := req.readyGraph != nil && req.readyGraph.image != nil && req.readyGraph.image.sources != nil
	graphIDs := sortedIDs(graph)
	// Membership is always evaluated against the complete current graph. P74
	// applies only to the order of this exact set, before any page is cut.
	eligible := map[string]storedBead{}
	effective := rules.ontology.effective(req.Project)
	for _, id := range graphIDs {
		if req.Scope != nil && req.readyGraph != nil && !req.readyGraph.scopeMembers[id] {
			continue
		}
		row := graph[id]
		st := state(row.doc)
		readyFilter, included := readyFilterForRow(row, req.Filter, !req.claimNext)
		if (parents != nil && !parents[id]) || !included || !matchesFilterSurface(row, req.Project, req.Scope, readyFilter, true) || !effective.ReadyFieldsPass(st) || !effective.ReadyEligible(st.Type, st.Status) {
			continue
		}
		if workflowBlocked[row.doc.ID] || row.doc.Fields["blocked"] == true {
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
		unblocked, err := rules.ontology.readyDependencies(row.doc, graph)
		if err != nil {
			return nil, nil, err
		}
		if !unblocked {
			continue
		}
		// Only the authorized membership needs ordering inputs. In particular,
		// a denied legacy row with unknown creation time must not prevent an
		// otherwise valid authorized set from being read.
		if req.authorizationFilter != nil {
			bead, err := readyBeadValue(row, shared)
			if err != nil {
				return nil, nil, err
			}
			allowed, err := req.authorizationFilter(ctx, r, bead)
			if err != nil {
				return nil, nil, err
			}
			if !allowed {
				continue
			}
		}
		eligible[id] = row
	}
	keys, err := readyOrderKeysFromStored(eligible, now, effective, stored)
	if err != nil {
		return nil, nil, err
	}
	return eligible, keys, nil
}

func (s *Service) readyPage(ctx context.Context, by model.PrincipalRef, req ReadyRequest, restartOnRevision bool, limit int, r driver.Reader, rules *readyRules) (BeadPage, error) {
	items, keys, err := s.readyItems(ctx, by, req, r, rules)
	if rules.err != nil {
		return BeadPage{}, rules.err
	}
	if err != nil {
		return BeadPage{}, err
	}
	includeEphemeral := true
	if req.Filter != nil && req.Filter.IncludeEphemeral != nil {
		includeEphemeral = *req.Filter.IncludeEphemeral
	}
	if s.workflowProvider() != nil && includeEphemeral {
		active, err := s.workflowProvider().ActiveIDsFor(ctx, by, workflowMeta(by, "bead.ready", req.Project, req.Agent))
		if err != nil {
			return BeadPage{}, err
		}
		filtered := items[:0]
		for _, item := range items {
			if _, collides := active[item.ID]; collides {
				continue
			}
			filtered = append(filtered, item)
		}
		items = filtered
	}
	if restartOnRevision && req.ClaimNextSeed != "" {
		items, err = spreadClaimNextItems(items, req.ClaimNextSeed, keys)
		if err != nil {
			return BeadPage{}, err
		}
	}
	if err := s.admit(ctx, by); err != nil {
		return BeadPage{}, err
	}
	view := r.Snapshot()
	if view.At == nil {
		return BeadPage{}, failure("internal_error", "ready reader has no snapshot revision")
	}
	if req.Position != nil && req.Scope != nil && req.readyGraph != nil && (!restartOnRevision || req.Position.AsOf.Revision == *view.At) && req.Position.ScopeCommitment != req.readyGraph.scopeCommitment {
		return BeadPage{}, failure("cursor_invalid", "typed scope membership changed; restart paging")
	}
	membership := ""
	if req.readySourceBinding {
		// Internal guarded collection binds the entire core order before any
		// slice, including a cutoff change without a durable revision. The
		// guard replaces this internal value with its authorized public digest.
		h := sha256.New()
		var length [8]byte
		for _, item := range items {
			binary.BigEndian.PutUint64(length[:], uint64(len(item.ID)))
			_, _ = h.Write(length[:])
			_, _ = h.Write([]byte(item.ID))
		}
		membership = hex.EncodeToString(h.Sum(nil))
	}
	page, err := pageResult(items, limit, req.Position, AsOf{Revision: *view.At, Incarnation: view.Incarnation}, false, restartOnRevision)
	if err == nil {
		page.ReadyMembership = membership
		if req.readyGraph != nil {
			page.ScopeCommitment = req.readyGraph.scopeCommitment
			if page.Next != nil {
				page.Next.ScopeCommitment = req.readyGraph.scopeCommitment
			}
		}
	}
	return page, err
}

type readyCombinedSnapshot struct {
	durable     []Bead
	durableKeys map[string]readyOrderKey
	workflow    workflowplugin.ReadySnapshot
	asOf        AsOf
	now         time.Time
}

var errReadyHeadChanged = failure("cursor_invalid", "ready source changed while collecting candidates; restart paging")

// readyCombinedSnapshot collects both planes while the core reader remains
// pinned and the provider supplies all of its eligibility facts from one
// checkpoint image. The returned bindings are the only inputs used to cut an
// aggregate page.
func (s *Service) readyCombinedSnapshot(ctx context.Context, by model.PrincipalRef, req ReadyRequest, r driver.Reader, rules *readyRules) (readyCombinedSnapshot, error) {
	if req.Scope != nil && req.scopeWorkflow == nil {
		if provider := s.workflowProvider(); provider != nil {
			image, err := provider.PinScopeReady(ctx)
			if err != nil {
				return readyCombinedSnapshot{}, err
			}
			req.scopeWorkflow = image
		}
	}
	var graph map[string]storedBead
	var err error
	if req.Scope != nil || req.readySourceBinding && rules.canRetain(req.Project) {
		graph, err = s.readReadyGraph(ctx, req, r, rules)
	} else {
		graph, err = rules.ontology.scanBeads(ctx, r, s.identityVerifier)
	}
	if rules.err != nil {
		return readyCombinedSnapshot{}, rules.err
	}
	if err != nil {
		return readyCombinedSnapshot{}, err
	}
	view := r.Snapshot()
	if view.At == nil {
		return readyCombinedSnapshot{}, failure("internal_error", "ready reader has no snapshot revision")
	}
	if image := req.scopeWorkflow; image != nil {
		covered, err := s.scopeCoversWorkflow(ctx, r, req.Project, image.Head, image.Namespace)
		if err != nil {
			return readyCombinedSnapshot{}, err
		}
		if !covered {
			if _, fenced := ctx.Value(scopedTerminalKey{}).(scopedTerminal); fenced {
				return readyCombinedSnapshot{}, port.ErrClaimNextReady
			}
			return readyCombinedSnapshot{}, errReadyHeadChanged
		}
	}
	var resolver *workflowCoreResolver
	if req.scopeWorkflow != nil {
		resolver = &workflowCoreResolver{service: s, principal: by, graph: graph, head: req.scopeWorkflow.Head, reader: r, readyRules: rules}
	} else {
		resolver, err = s.workflowBlockerResolverForGraph(ctx, by, r, graph, rules)
		if err != nil {
			return readyCombinedSnapshot{}, err
		}
	}
	if req.Scope != nil {
		resolver.selectedProject, resolver.scopeBudget = req.Project, &req.ScopeBudget
	}
	types := []string(nil)
	if req.Filter != nil {
		types = req.Filter.Types
	}
	now := s.now().UTC()
	includeEphemeral := true
	if req.Filter != nil && req.Filter.IncludeEphemeral != nil {
		includeEphemeral = *req.Filter.IncludeEphemeral
	}
	meta := workflowMeta(by, "bead.ready", req.Project, req.Agent)
	var provider workflowplugin.ReadySnapshot
	if req.scopeWorkflow != nil {
		members := map[string]bool(nil)
		if req.readyGraph != nil {
			members = req.readyGraph.scopeMembers
		}
		provider, err = req.scopeWorkflow.ReadySnapshotWithResolverAndCoreForScope(ctx, by, types, meta, includeEphemeral, sortedIDs(graph), resolver, members)
	} else {
		provider, err = s.workflowProvider().ReadySnapshotWithResolverAndCore(ctx, by, req.Project, types, meta, includeEphemeral, sortedIDs(graph), resolver)
	}
	if err != nil {
		return readyCombinedSnapshot{}, err
	}
	provider.Items = req.scopedReadyWorkflowItems(provider.Items)
	if provider.OrderAt.IsZero() {
		return readyCombinedSnapshot{}, failure("internal_error", "workflow ready snapshot has no ordering clock")
	}
	// The provider owns claim expiry and its run creation clock. Use that same
	// observed instant for durable rank classification so a controlled provider
	// clock cannot make live claims appear expired or split the two order planes.
	now = provider.OrderAt.UTC()
	if req.scopeWorkflow == nil {
		current, err := s.store.Meta(ctx)
		if err != nil {
			return readyCombinedSnapshot{}, mapped(err)
		}
		if current.Incarnation != view.Incarnation {
			return readyCombinedSnapshot{}, mapped(driver.ErrIncarnationChanged{From: view.Incarnation, To: current.Incarnation})
		}
		if current.Head.String() != view.At.String() {
			return readyCombinedSnapshot{}, errReadyHeadChanged
		}
	}
	workflowBlocked := make(map[string]bool, len(graph))
	lookup := func(id string) (workflowplugin.OrdinaryParentFact, error) { return provider.OrdinaryParents[id], nil }
	for _, id := range sortedIDs(graph) {
		blocked, err := resolver.mixedParentBlocked(ctx, model.RefByID(id, model.Natural64(0)), lookup)
		if err != nil {
			return readyCombinedSnapshot{}, err
		}
		workflowBlocked[id] = blocked
	}
	var parents mixedReadyParents
	if req.Scope != nil && req.Filter != nil && req.Filter.Parent != "" {
		parents, err = scopedReadyParentFilter(ctx, r, req.Filter.Parent, provider, resolver, req.readyGraph.scopeMembers, includeEphemeral, req.ScopeBudget)
	} else {
		parents, err = mixedReadyParentFilter(ctx, r, req.Filter, provider, graph, includeEphemeral)
	}
	if err != nil {
		return readyCombinedSnapshot{}, err
	}
	coreReq := req
	if req.Filter != nil && req.Filter.Parent != "" {
		// Parent selection has already consumed the complete ordinary index and
		// this provider checkpoint. Keep every source row in the blocker graph.
		filter := *req.Filter
		filter.Parent = ""
		coreReq.Filter = &filter
	}
	durable, keys, err := s.readyItemsFromGraph(ctx, by, coreReq, r, graph, workflowBlocked, now, rules)
	if rules.err != nil {
		return readyCombinedSnapshot{}, rules.err
	}
	if err != nil {
		return readyCombinedSnapshot{}, err
	}
	if parents.ordinary != nil {
		filtered := durable[:0]
		for _, item := range durable {
			if parents.ordinary[item.ID] {
				filtered = append(filtered, item)
			}
		}
		durable = filtered
	}
	provider.Items, err = s.filterReadyWorkflowItems(ctx, by, r, req, provider.Items, parents.workflow)
	if err != nil {
		return readyCombinedSnapshot{}, err
	}
	if includeEphemeral {
		filtered := durable[:0]
		for _, item := range durable {
			if _, collides := provider.ActiveIDs[item.ID]; collides {
				continue
			}
			filtered = append(filtered, item)
		}
		durable = filtered
	}
	if err := s.admit(ctx, by); err != nil {
		return readyCombinedSnapshot{}, err
	}
	return readyCombinedSnapshot{durable: durable, durableKeys: keys, workflow: provider, asOf: AsOf{Revision: *view.At, Incarnation: view.Incarnation}, now: now}, nil
}

// A workflow run is a provider identity with its own point permission. The
// provider has already supplied the item's run from its checkpoint. Check its
// disclosure directly, since runs have no ordinary node registry reservation.
func workflowRunProjection(ctx context.Context, read func(context.Context, model.Ref) (bool, error)) func(string) (string, error) {
	seen := map[string]string{}
	return func(id string) (string, error) {
		if read == nil || id == "" {
			return id, nil
		}
		if visible, ok := seen[id]; ok {
			return visible, nil
		}
		allowed, err := read(ctx, model.RefByID(id, "0"))
		if err != nil {
			return "", err
		}
		visible := ""
		if allowed {
			visible = id
		}
		seen[id] = visible
		return visible, nil
	}
}

func (req ReadyRequest) scopedReadyWorkflowItems(items []workflowplugin.ItemView) []workflowplugin.ItemView {
	if req.Scope == nil {
		return items
	}
	selected := make([]workflowplugin.ItemView, 0, len(items))
	if req.readyGraph != nil {
		for _, item := range items {
			if req.readyGraph.scopeMembers[item.ID] {
				selected = append(selected, item)
			}
		}
	}
	return selected
}

func (s *Service) filterReadyWorkflowItems(ctx context.Context, by model.PrincipalRef, r driver.Reader, req ReadyRequest, items []workflowplugin.ItemView, parents map[string]bool) ([]workflowplugin.ItemView, error) {
	filter := req.Filter
	read := s.nodeReportAccess(ctx, by, r)
	if filter == nil && read == nil && parents == nil {
		return items, nil
	}
	var readItem HistoryLinkAccess
	if read != nil {
		if req.scopeWorkflow != nil {
			readItem = s.scopedWorkflowPointAccess(ctx, by, r, req)
		} else {
			readItem = func(_ string, ref model.Ref) (bool, error) { return read(ctx, ref) }
		}
	}
	filtered := make([]workflowplugin.ItemView, 0, len(items))
	// A run is not the selected member and must not inherit its routing hint.
	visibleRun := workflowRunProjection(ctx, read)
	for _, item := range filterSelectionWorkflowItems(items, filter) {
		if readItem != nil {
			allowed, err := readItem(item.Project, model.RefByID(item.ID, "0"))
			if err != nil {
				return nil, err
			}
			if !allowed {
				continue
			}
		}
		if parents != nil && !parents[item.ID] {
			continue
		}
		if filter != nil && filter.Priority != nil {
			priority, err := beadPriority(workflowBead(item))
			if err != nil {
				return nil, err
			}
			if priority != *filter.Priority {
				continue
			}
		}
		run, err := visibleRun(item.RunID)
		if err != nil {
			return nil, err
		}
		item.RunID = run
		filtered = append(filtered, item)
	}
	return filtered, nil
}

// The combined queue compares durable and workflow items using the same
// ordering rule before cutting the page.
type combinedReadyEntry struct {
	item  Bead
	key   readyOrderKey
	plane int
}

func workflowReadyOrderKey(effective ontology.Effective, item Bead, now time.Time) (readyOrderKey, error) {
	created := item.CreatedAt
	if created.IsZero() {
		return readyOrderKey{}, failure("internal_error", "workflow ready item has no authoritative creation time")
	}
	if effective.LegacyContract() {
		rank, problems := ontology.HistoricalReadyRank(item.Fields)
		err := violationsError(problems)
		if err != nil {
			return readyOrderKey{}, err
		}
		return liveReadyOrderKey(created, now, rank, item.Revision), nil
	}
	tuple, problems := effective.ReadyTuple(item.Type, item.ID, item.Fields, created)
	if len(problems) != 0 {
		return readyOrderKey{}, failure("internal_error", "invalid workflow ready field")
	}
	return readyOrderKey{ReadySortKey: pipeline.ReadySortKey{CreatedAt: created}, declared: tuple}, nil
}

func combinedReadyItems(effective ontology.Effective, durable []Bead, durableKeys map[string]readyOrderKey, workflow []workflowplugin.ItemView, now time.Time) ([]Bead, map[string]readyOrderKey, error) {
	entries := make([]combinedReadyEntry, 0, len(durable)+len(workflow))
	keys := make(map[string]readyOrderKey, len(durable)+len(workflow))
	for _, item := range durable {
		key, ok := durableKeys[item.ID]
		if !ok {
			return nil, nil, failure("internal_error", "durable ready order is missing a candidate key")
		}
		entries = append(entries, combinedReadyEntry{item: item, key: key})
		keys[item.ID] = key
	}
	for _, item := range workflow {
		bead := workflowBead(item)
		key, err := workflowReadyOrderKey(effective, bead, now)
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, combinedReadyEntry{item: bead, key: key, plane: 1})
		keys[bead.ID] = key
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if n := compareReadyPosition(a.key, b.key); n != 0 {
			return n < 0
		}
		if a.item.ID != b.item.ID {
			return a.item.ID < b.item.ID
		}
		return a.plane < b.plane
	})
	items := make([]Bead, len(entries))
	for i, entry := range entries {
		items[i] = entry.item
	}
	return items, keys, nil
}

func combinedReadyMembership(items []Bead) string {
	h := sha256.New()
	var length [8]byte
	for _, item := range items {
		binary.BigEndian.PutUint64(length[:], uint64(len(item.ID)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(item.ID))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// spreadClaimNextItems rotates equal hybrid-key groups by a stable offset.
// It never crosses a bucket, rank or creation-time boundary. The optional
// projection preserves the existing helper's priority-only test callers;
// the live queue always supplies the complete keys from its pinned snapshot.
// The ordinary bead.ready path never calls this.
func spreadClaimNextItems(items []Bead, seed string, order ...map[string]readyOrderKey) ([]Bead, error) {
	if len(items) < 2 || seed == "" {
		return items, nil
	}
	ordered := append([]Bead(nil), items...)
	for start := 0; start < len(ordered); {
		var groupPriority int
		if len(order) > 0 {
			key := order[0][ordered[start].ID]
			// The authored tuple includes an ID tie-breaker, so distinct rows are
			// never interchangeable for a marked queue.
			if key.declared != nil {
				start++
				continue
			}
			groupPriority = key.sourceRank
		} else {
			var err error
			groupPriority, err = beadPriority(ordered[start])
			if err != nil {
				return nil, err
			}
		}
		end := start + 1
		for end < len(ordered) {
			var same bool
			if len(order) > 0 {
				same = compareReadyPosition(order[0][ordered[start].ID], order[0][ordered[end].ID]) == 0
			} else {
				rank, err := beadPriority(ordered[end])
				if err != nil {
					return nil, err
				}
				same = rank == groupPriority
			}
			if !same {
				break
			}
			end++
		}
		if end-start > 1 {
			groupSeed := sha256.Sum256([]byte(seed + "\x00" + strconv.Itoa(groupPriority)))
			offset := int(binary.BigEndian.Uint64(groupSeed[:8]) % uint64(end-start))
			if offset != 0 {
				rotated := append([]Bead(nil), ordered[start+offset:end]...)
				rotated = append(rotated, ordered[start:start+offset]...)
				copy(ordered[start:end], rotated)
			}
		}
		start = end
	}
	return ordered, nil
}

func (s *Service) Ready(ctx context.Context, by model.PrincipalRef, req ReadyRequest) (BeadPage, error) {
	if req.Scope != nil && req.readyGraph == nil {
		req.readyGraph = &readyGraphSelection{owner: s}
	}
	if req.Scope != nil && req.authorizationFilter == nil && s.mayReadIndexedScope(ctx, by) {
		page, _, err := s.SelectIndexedScopeReady(ctx, by, req, false, nil)
		if !errors.Is(err, driver.ErrUnsupported) {
			return page, mapped(err)
		}
		if req.Position != nil && req.Position.ScopeOrderToken != "" {
			return BeadPage{}, failure("cursor_invalid", "certified scope ready order is unavailable; restart paging")
		}
	}
	read, closeRead := s.nodeRelationAccess(ctx, by)
	defer closeRead()
	if read != nil {
		existing := req.authorizationFilter
		req.authorizationFilter = func(ctx context.Context, r driver.Reader, bead Bead) (bool, error) {
			if existing != nil {
				allowed, err := existing(ctx, r, bead)
				if err != nil || !allowed {
					return false, err
				}
			}
			return read(bead.Project, model.RefByID(bead.ID, "0"))
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		page, err := s.readyCombined(ctx, by, req, false)
		if err == nil && read != nil {
			for i := range page.Items {
				if err := page.Items[i].projectNodeRelations(read); err != nil {
					return BeadPage{}, err
				}
			}
		}
		if !errors.Is(err, errReadyHeadChanged) || req.Position != nil || req.Cursor != "" {
			return page, err
		}
		if err := ctx.Err(); err != nil {
			return BeadPage{}, err
		}
		if req.Scope != nil {
			req.readyGraph = &readyGraphSelection{owner: s}
		}
	}
	return BeadPage{}, failure("busy", "ready source changed during repeated first-page reads")
}

// ReadyWithFilter is the composition-root entry point for a compiled finite
// authorization predicate. Keeping this capability separate from the public
// ReadyRequest prevents a transport caller from supplying an arbitrary
// predicate while allowing the guarded adapter to filter before pageResult.
func (s *Service) ReadyWithFilter(ctx context.Context, by model.PrincipalRef, req ReadyRequest, filter ReadyAuthorizer) (BeadPage, error) {
	req.authorizationFilter = filter
	req.readySourceBinding = true
	req.readyGraph = &readyGraphSelection{owner: s}
	if req.Position != nil && req.Position.readyGraph != nil {
		req.readyGraph = req.Position.readyGraph
	}
	page, err := s.Ready(ctx, by, req)
	if err == nil && page.Next != nil {
		page.Next.readyGraph = req.readyGraph
	}
	return page, err
}

func (s *Service) readyCombined(ctx context.Context, by model.PrincipalRef, req ReadyRequest, restartOnRevision bool) (BeadPage, error) {
	limit, err := pageOptions(pageProject(ctx, req.Project), req.ViewID, req.Cursor, req.Filter, req.Limit)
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
	if req.Scope != nil {
		authorizeScope := s.AuthorizeScopeAt
		if req.claimNext {
			authorizeScope = s.authorizeClaimNextScopeAt
		}
		if err := authorizeScope(ctx, by, r, *req.Scope.Model()); err != nil {
			return BeadPage{}, err
		}
	}
	rules := s.readyRules(ctx, r, s.ontology)
	effective, err := rules.selectProject(req.Project, req.Filter)
	if err != nil {
		return BeadPage{}, err
	}

	if s.workflowProvider() == nil {
		if req.Position != nil && (req.Position.Workflow || req.Position.WorkflowSnapshot != nil) {
			return BeadPage{}, failure("cursor_invalid", "workflow provider is unavailable; restart paging")
		}
		return s.readyPage(ctx, by, req, restartOnRevision, limit, r, rules)
	}
	workflowPhase := req.Position != nil && req.Position.Workflow
	if req.Position != nil && (workflowPhase || req.Position.WorkflowSnapshot == nil) {
		if req.Scope != nil {
			return BeadPage{}, failure("cursor_invalid", "typed scope ready requires an aggregate snapshot; restart paging")
		}
		if !effective.LegacyContract() {
			return BeadPage{}, failure("cursor_invalid", "workflow cursor predates declared ready ordering; restart paging")
		}
	}
	if req.Position != nil && !workflowPhase && req.Position.WorkflowSnapshot == nil && req.Position.ReadyMembership != "" {
		return BeadPage{}, failure("cursor_invalid", "aggregate ready cursor is missing its snapshot binding")
	}
	coreReq := req
	coreLimit := limit
	if workflowPhase {
		// Observe the current core incarnation without applying a provider
		// offset to core content or re-emitting the first phase.
		coreReq.Position = nil
		coreLimit = 1
	}
	if !workflowPhase && (req.Position == nil || req.Position.WorkflowSnapshot != nil) {
		return s.readyCombinedPage(ctx, by, coreReq, limit, restartOnRevision, r, rules)
	}
	page, err := s.readyPage(ctx, by, coreReq, restartOnRevision, coreLimit, r, rules)
	if err != nil {
		return BeadPage{}, err
	}
	if workflowPhase && req.Position.AsOf.Incarnation != page.AsOf.Incarnation {
		return BeadPage{}, mapped(driver.ErrIncarnationChanged{From: req.Position.AsOf.Incarnation, To: page.AsOf.Incarnation})
	}
	// Core rows retain their existing live pagination. Only after consuming
	// them do we capture a provider snapshot for the second phase.
	if !workflowPhase && page.Next != nil {
		return page, nil
	}
	types := []string(nil)
	if req.Filter != nil {
		types = req.Filter.Types
	}
	includeEphemeral := true
	if req.Filter != nil && req.Filter.IncludeEphemeral != nil {
		includeEphemeral = *req.Filter.IncludeEphemeral
	}
	snapshot, err := s.workflowProvider().ReadySnapshotWithResolver(ctx, by, req.Project, types, workflowMeta(by, "bead.ready", req.Project, req.Agent), includeEphemeral, &workflowCoreResolver{service: s, principal: by, reader: r, readyRules: rules})
	if rules.err != nil {
		return BeadPage{}, rules.err
	}
	if err != nil {
		return BeadPage{}, err
	}
	binding := &WorkflowPageSnapshot{Revision: model.Revision(snapshot.Revision), ValidUntil: snapshot.ValidUntil}
	if !binding.Valid() {
		return BeadPage{}, failure("internal_error", "invalid workflow ready snapshot")
	}
	items, err := s.filterReadyWorkflowItems(ctx, by, r, req, snapshot.Items, nil)
	if err != nil {
		return BeadPage{}, err
	}
	if req.Filter != nil && len(req.Filter.Resources) != 0 {
		filtered := make([]workflowplugin.ItemView, 0, len(items))
		for _, item := range items {
			if slices.Contains(req.Filter.Resources, item.ID) {
				filtered = append(filtered, item)
			}
		}
		items = filtered
	}
	page.WorkflowSnapshot = binding
	offset := 0
	if workflowPhase {
		if req.Position.WorkflowSnapshot == nil || !req.Position.WorkflowSnapshot.Valid() {
			return BeadPage{}, failure("cursor_invalid", "workflow cursor is not snapshot-bound; restart paging")
		}
		if !req.Position.WorkflowSnapshot.Equal(binding) {
			if !restartOnRevision {
				return BeadPage{}, failure("cursor_invalid", "workflow ready membership changed; restart paging")
			}
			// ClaimNext is an internal live walker. Its own successful claims
			// change the provider generation; restart rather than skipping rows.
		} else {
			offset = req.Position.Offset
		}
		if offset > len(items) {
			return BeadPage{}, failure("cursor_invalid", "workflow cursor is beyond the captured ready set")
		}
		page.Items = nil
		page.Next = nil
	}
	remaining := limit - len(page.Items)
	end := min(offset+remaining, len(items))
	for _, item := range items[offset:end] {
		page.Items = append(page.Items, workflowBead(item))
	}
	if end < len(items) {
		page.Next = &PagePosition{Offset: end, AsOf: page.AsOf, Workflow: true, WorkflowSnapshot: binding}
		if req.readyGraph != nil {
			page.Next.ScopeCommitment = req.readyGraph.scopeCommitment
		}
	}
	return page, nil
}

func (s *Service) readyCombinedPage(ctx context.Context, by model.PrincipalRef, req ReadyRequest, limit int, restartOnRevision bool, r driver.Reader, rules *readyRules) (BeadPage, error) {
	if req.Position != nil && req.Position.AsOf.Incarnation != "" {
		meta, err := s.store.Meta(ctx)
		if err != nil {
			return BeadPage{}, mapped(err)
		}
		if meta.Incarnation != req.Position.AsOf.Incarnation {
			return BeadPage{}, mapped(driver.ErrIncarnationChanged{From: req.Position.AsOf.Incarnation, To: meta.Incarnation})
		}
	}
	combined, err := s.readyCombinedSnapshot(ctx, by, req, r, rules)
	if err != nil {
		return BeadPage{}, err
	}
	durable, durableKeys, asOf := combined.durable, combined.durableKeys, combined.asOf
	snapshot := combined.workflow
	binding := &WorkflowPageSnapshot{Revision: model.Revision(snapshot.Revision), ValidUntil: snapshot.ValidUntil}
	if !binding.Valid() {
		return BeadPage{}, failure("internal_error", "invalid workflow ready snapshot")
	}
	position := req.Position
	if position != nil && (position.WorkflowSnapshot == nil || position.ReadyMembership == "") {
		return BeadPage{}, failure("cursor_invalid", "aggregate ready cursor is missing its snapshot binding")
	}
	if position != nil && position.WorkflowSnapshot != nil {
		if !position.WorkflowSnapshot.Valid() {
			return BeadPage{}, failure("cursor_invalid", "workflow cursor is not snapshot-bound; restart paging")
		}
		if !position.WorkflowSnapshot.Equal(binding) {
			if !restartOnRevision {
				return BeadPage{}, failure("cursor_invalid", "workflow ready membership changed; restart paging")
			}
			position = nil
		}
	}
	workflowItems := snapshot.Items
	if req.Filter != nil && len(req.Filter.Resources) != 0 {
		filtered := make([]workflowplugin.ItemView, 0, len(workflowItems))
		for _, item := range workflowItems {
			if slices.Contains(req.Filter.Resources, item.ID) {
				filtered = append(filtered, item)
			}
		}
		workflowItems = filtered
	}
	items, keys, err := combinedReadyItems(rules.ontology.effective(req.Project), durable, durableKeys, workflowItems, combined.now)
	if err != nil {
		return BeadPage{}, err
	}
	if restartOnRevision && req.ClaimNextSeed != "" {
		items, err = spreadClaimNextItems(items, req.ClaimNextSeed, keys)
		if err != nil {
			return BeadPage{}, err
		}
	}
	if len(durable) == 0 && req.Position == nil {
		// Keep the released provider-only cursor shape for direct callers that
		// already understand the workflow phase. Guarded callers must retain an
		// aggregate cursor even when the durable plane is empty, otherwise their
		// next page would lose the combined membership digest and be mistaken
		// for a fresh durable read.
		page := BeadPage{AsOf: asOf, WorkflowSnapshot: binding}
		membership := combinedReadyMembership(items)
		page.ReadyMembership = membership
		if req.readyGraph != nil {
			page.ScopeCommitment = req.readyGraph.scopeCommitment
		}
		end := min(limit, len(items))
		page.Items = append([]Bead(nil), items[:end]...)
		if end < len(items) {
			page.Next = &PagePosition{Offset: end, AsOf: asOf, WorkflowSnapshot: binding, ReadyMembership: membership, ScopeCommitment: page.ScopeCommitment}
		}
		return page, nil
	}
	if position != nil {
		if position.AsOf.Incarnation != asOf.Incarnation {
			return BeadPage{}, mapped(driver.ErrIncarnationChanged{From: position.AsOf.Incarnation, To: asOf.Incarnation})
		}
		if position.AsOf.Revision.String() != asOf.Revision.String() {
			if !restartOnRevision {
				return BeadPage{}, failure("cursor_invalid", "durable ready membership changed; restart paging")
			}
			position = nil
		}
		if position != nil && position.WorkflowSnapshot != nil && !position.WorkflowSnapshot.Equal(binding) {
			if !restartOnRevision {
				return BeadPage{}, failure("cursor_invalid", "workflow ready membership changed; restart paging")
			}
			position = nil
		}
		membership := combinedReadyMembership(items)
		if position != nil && position.ReadyMembership != "" && position.ReadyMembership != membership {
			if !restartOnRevision {
				return BeadPage{}, failure("cursor_invalid", "combined ready membership changed; restart paging")
			}
			position = nil
		}
		if position != nil && req.readyGraph != nil && position.ScopeCommitment != req.readyGraph.scopeCommitment {
			if !restartOnRevision {
				return BeadPage{}, failure("cursor_invalid", "typed scope membership changed; restart paging")
			}
			position = nil
		}
		if position != nil && position.Offset > len(items) {
			return BeadPage{}, failure("cursor_invalid", "aggregate ready cursor is beyond the captured ready set")
		}
	}
	membership := combinedReadyMembership(items)
	page, err := pageResult(items, limit, position, asOf, false, restartOnRevision)
	if err != nil {
		return BeadPage{}, err
	}
	page.WorkflowSnapshot = binding
	page.ReadyMembership = membership
	if req.readyGraph != nil {
		page.ScopeCommitment = req.readyGraph.scopeCommitment
		if position != nil && position.ScopeCommitment != page.ScopeCommitment {
			return BeadPage{}, failure("cursor_invalid", "typed scope membership changed; restart paging")
		}
	}
	if page.Next != nil {
		page.Next.WorkflowSnapshot = binding
		page.Next.ReadyMembership = membership
		page.Next.ScopeCommitment = page.ScopeCommitment
	}
	return page, nil
}

func workflowBead(item workflowplugin.ItemView) Bead {
	fields := cloneMap(item.Fields)
	if fields == nil {
		fields = map[string]any{}
	}
	fields["title"] = item.Title
	bead := Bead{ID: item.ID, Type: item.Type, Project: item.Project, Revision: item.Revision, Status: item.Status, CreatedAt: item.CreatedAt.UTC(),
		Fields: fields, Metadata: item.Metadata, Parent: refID(item.Parent), Labels: append([]string(nil), item.Labels...), Links: append([]workflowplugin.RelationView(nil), item.Links...),
		Blocked: item.Blocked, ChildCounter: item.ChildCounter, Plane: item.Plane, Kind: item.Kind, Plugin: item.Plugin, WorkflowRunID: item.RunID}
	if item.Claim != nil {
		bead.Assignee = item.Claim.Agent
	}
	return bead
}

func refID(ref *model.Ref) string {
	if ref == nil {
		return ""
	}
	return ref.ID
}

func (s *Service) workflowGetResult(ctx context.Context, by model.PrincipalRef, item workflowplugin.ItemView) (GetResult, error) {
	if MarkedNodeRequest(ctx) && item.RunID != "" {
		current, err := s.reader(ctx, by, nil)
		if err != nil {
			return GetResult{}, err
		}
		defer current.Close()
		run, err := workflowRunProjection(ctx, s.nodeReportAccess(ctx, by, current))(item.RunID)
		if err != nil {
			return GetResult{}, err
		}
		item.RunID = run
	}
	result := GetResult{Bead: workflowBead(item), Comments: []Comment{}}
	if item.Claim != nil {
		result.Lease = &Lease{Principal: item.Claim.Principal, Agent: item.Claim.Agent, ExpiresAt: item.Claim.ExpiresAt, TTL: workflowplugin.ClaimTTL, Epoch: item.Claim.Generation}
	}
	for _, comment := range item.Comments {
		value := Comment{Body: comment.Body, Principal: comment.Principal, Time: comment.Time}
		if comment.Source != nil {
			source := s.source.Load()
			if source == nil || source.active[item.ID] != item.Project || comment.Source.Project != item.Project {
				return GetResult{}, failure("internal_error", "source comment has no admitted import binding")
			}
			imported, err := pipeline.NewImportedComment(source.profile, comment.Body, comment.Source.Author, comment.Time, source.restoreTime)
			if err != nil {
				return GetResult{}, failure("internal_error", "invalid imported workflow comment")
			}
			value = Comment{Body: imported.Body, Principal: imported.Principal, Time: imported.Time, Origin: imported.Origin, SourceAuthor: imported.SourceAuthor, SourceTime: imported.SourceTime}
		}
		result.Comments = append(result.Comments, value)
	}
	return result, nil
}

// ClaimNextReadyPage is the queue-specific live pager. A revision change
// restarts its offset from the beginning of the newly observed ready set.
func (s *Service) ClaimNextReadyPage(ctx context.Context, by model.PrincipalRef, req ReadyRequest) (BeadPage, error) {
	req.claimNext = true
	if req.Scope == nil {
		return s.readyCombined(ctx, by, req, true)
	}
	for attempt := 0; attempt < 3; attempt++ {
		req.readyGraph = &readyGraphSelection{owner: s}
		page, err := s.readyCombined(ctx, by, req, true)
		if !errors.Is(err, errReadyHeadChanged) {
			return page, err
		}
		// The provider observed a different Head between opening the core
		// reader and pinning its checkpoint. Restart this live walk.
		req.Position = nil
	}
	return BeadPage{}, failure("busy", "claimNext source changed during repeated ready reads")
}

// ReadyCandidates evaluates the complete ready set on a supplied snapshot.
// ClaimNext's terminal transaction probe uses this to inspect the same fresh
// write snapshot after head acquisition without opening a second reader.
func (s *Service) ReadyCandidates(ctx context.Context, by model.PrincipalRef, req ReadyRequest, reader driver.Reader) ([]Bead, error) {
	if _, err := pageOptions(pageProject(ctx, req.Project), req.ViewID, req.Cursor, req.Filter, 1000); err != nil {
		return nil, err
	}
	if reader == nil {
		return nil, failure("internal_error", "ready probe reader is unavailable")
	}
	if req.Scope != nil && req.readyGraph == nil {
		req.readyGraph = &readyGraphSelection{owner: s}
	}
	rules := s.readyRules(ctx, reader, s.ontology)
	if _, err := rules.selectProject(req.Project, req.Filter); err != nil {
		return nil, err
	}
	req.claimNext = true
	var items []Bead
	var err error
	if req.Scope != nil && s.workflowProvider() != nil {
		if terminal, ok := ctx.Value(scopedTerminalKey{}).(scopedTerminal); ok {
			req.scopeWorkflow, req.Agent = terminal.image, terminal.agent
		}
		combined, e := s.readyCombinedSnapshot(ctx, by, req, reader, rules)
		if e != nil {
			return nil, e
		}
		items = combined.durable
		for _, item := range combined.workflow.Items {
			if req.Filter == nil || len(req.Filter.Resources) == 0 || slices.Contains(req.Filter.Resources, item.ID) {
				items = append(items, workflowBead(item))
			}
		}
	} else {
		items, _, err = s.readyItems(ctx, by, req, reader, rules)
	}
	if rules.err != nil {
		return nil, rules.err
	}
	if err == nil && req.Scope != nil && req.ScopeCommitment != "" && req.ScopeCommitment != req.readyGraph.scopeCommitment {
		return nil, port.ErrClaimNextReady
	}
	return items, err
}

func (s *Service) History(ctx context.Context, by model.PrincipalRef, req HistoryRequest) (BeadPage, error) {
	limit, err := pageOptions(pageProject(ctx, req.Project), "", req.Cursor, req.Filter, req.Limit)
	if model.ScopeFromContext(ctx) == nil && err == nil {
		err = s.validateLegacyFilter(req.Project, req.Filter)
	}
	if err != nil {
		return BeadPage{}, err
	}
	if err := validatePosition(req.Position); err != nil {
		return BeadPage{}, err
	}
	if err := ValidateAsOf(req.AsOf); err != nil {
		return BeadPage{}, err
	}
	// RPC binds an instant cursor to the original selector; the trusted domain
	// position carries its resolved revision so continuation never re-resolves.
	if req.Position != nil && ((req.AsOf.Instant == nil && req.Position.AsOf.Revision.String() != req.AsOf.Revision.String()) || (req.AsOf.Incarnation != "" && req.Position.AsOf.Incarnation != req.AsOf.Incarnation)) {
		return BeadPage{}, failure("cursor_invalid", "history page does not match requested asOf")
	}
	if req.Position != nil {
		req.AsOf = req.Position.AsOf
	}
	r, err := s.reader(ctx, by, &req.AsOf)
	if err != nil {
		return BeadPage{}, err
	}
	defer r.Close()
	scope := model.ScopeFromContext(ctx)
	useScopeIndex := req.Scope != nil
	if scope != nil {
		epoch, err := s.identityVerifier.Epoch(ctx, r)
		if err != nil {
			return BeadPage{}, mapped(err)
		}
		useScopeIndex = epoch != nil && req.Scope != nil
	}
	var graph map[string]storedBead
	var selectionCommitment string
	if useScopeIndex {
		selected, selectErr := s.selectScope(ctx, r, req.Project, req.Scope, req.ScopeBudget, true)
		if selectErr != nil {
			return BeadPage{}, selectErr
		}
		graph = selected.Rows
		selectionCommitment = selected.Commitment
	} else {
		graph, err = scanBeadRecords(ctx, r, s.beadReadDecoder(ctx, r, true))
	}
	if err != nil {
		return BeadPage{}, err
	}
	parents, err := s.parentFilter(ctx, r, req.Filter, false)
	if err != nil {
		return BeadPage{}, err
	}
	var current driver.Reader
	if _, marked := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller); marked || scope != nil {
		current, err = s.reader(ctx, by, nil)
		if err != nil {
			return BeadPage{}, err
		}
		defer current.Close()
	}
	var currentPolicy *scopemigration.PolicyView
	var target scopeclosure.Node
	if scope != nil {
		currentPolicy, target, err = s.activeScopeAt(ctx, by, current, *scope)
		if err != nil {
			return BeadPage{}, err
		}
		if err := checkLegacyFilter(currentPolicy.Ontology.Effective(target.Overlay), req.Filter); err != nil {
			return BeadPage{}, err
		}
	}
	read, closeRead := s.nodeRelationAccess(ctx, by)
	defer closeRead()
	items := []Bead{}
	var legacyMembers []string
	for _, id := range sortedIDs(graph) {
		row := graph[id]
		if (parents != nil && !parents[id]) || !matchesFilterSurface(row, req.Project, req.Scope, req.Filter, false) {
			continue
		}
		if scope != nil && !useScopeIndex {
			target, found := currentPolicy.SourceScope(row.doc.Project)
			if !found || target.ID != scope.ID {
				continue
			}
			legacyMembers = append(legacyMembers, id)
		}
		bead, err := beadValue(row)
		if err != nil {
			return BeadPage{}, err
		}
		if current != nil {
			err := s.authorizeNodeReference(ctx, by, current, row.record.Ref)
			var denied *model.Error
			if errors.As(err, &denied) && denied.Data.Code == "not_found" {
				continue
			}
			if err != nil {
				return BeadPage{}, err
			}
		}
		if err := bead.projectNodeRelations(read); err != nil {
			return BeadPage{}, err
		}
		items = append(items, bead)
	}
	if err := s.admit(ctx, by); err != nil {
		return BeadPage{}, err
	}
	if scope != nil && !useScopeIndex {
		// Before R, the sealed legacy mapping supplies the selected
		// membership. Bind the entire selection before page slicing.
		selectionCommitment = scopeCommitment(*ScopeFromSelector(scope), currentPolicy.Ontology, target.Revision, legacyMembers)
	}
	view := r.Snapshot()
	if req.Position != nil && req.Scope != nil && req.Position.ScopeCommitment != selectionCommitment {
		return BeadPage{}, failure("cursor_invalid", "typed scope membership changed; restart paging")
	}
	page, err := pageResult(items, limit, req.Position, AsOf{Revision: *view.At, Incarnation: view.Incarnation}, true, false)
	if err != nil {
		return BeadPage{}, err
	}
	page.ScopeCommitment = selectionCommitment
	if page.Next != nil {
		page.Next.ScopeCommitment = selectionCommitment
	}
	return page, nil
}
