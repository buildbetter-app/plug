package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ScopeSelector carries the public address and, for explicit internal queries,
// its relation and traversal mode. Public queries resolve both at their pinned view.
type ScopeSelector struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Relation string `json:"relation"`
	Nested   bool   `json:"nested,omitempty"`
}

// Model returns the public address without storage traversal options.
func (s *ScopeSelector) Model() *model.ScopeSelector {
	if s == nil {
		return nil
	}
	return &model.ScopeSelector{Type: s.Type, ID: s.ID}
}

func ScopeFromSelector(s *model.ScopeSelector) *ScopeSelector {
	if s == nil {
		return nil
	}
	return &ScopeSelector{Type: s.Type, ID: s.ID}
}

// ScopeBudget bounds candidate materialization and dependency expansion. A
// zero budget selects the conservative certified defaults.
type ScopeBudget struct {
	MaxCandidates int `json:"maxCandidates,omitempty"`
	MaxDepth      int `json:"maxDepth,omitempty"`
	MaxWork       int `json:"maxWork,omitempty"`
}

const (
	defaultScopeCandidates = 100000
	defaultScopeDepth      = 64
	defaultScopeWork       = 1000000
)

func (s ScopeSelector) Validate() error {
	if s.Type == "" || s.ID == "" || s.Nested && s.Relation == "" {
		return failure("invalid_params", "typed scope requires type and id, and nested overrides require an explicit relation")
	}
	ref := model.RefByID(s.ID, model.Natural64(0))
	if err := driver.ValidateEdgePropertyRef(ref); err != nil {
		return failure("invalid_params", "typed scope ID must be a branch-zero node ID")
	}
	return nil
}

// A public address never lets the caller switch the membership relation or
// omit closure that the author of the selected declaration requires.
func (s ScopeSelector) resolve(effective ontology.Effective) (ScopeSelector, ontology.ScopeRelation, error) {
	if s.Relation == "" {
		name, ok := effective.UniqueScopeRelation(s.Type)
		if !ok {
			return s, ontology.ScopeRelation{}, failure("unsupported", "typed scope has no unambiguous membership relation")
		}
		relation, _ := effective.ScopeRelation(name)
		s.Relation = name
		s.Nested = relation.Membership.AllowNestedScopes
		return s, relation, nil
	}
	relation, ok := effective.ScopeRelation(s.Relation)
	if !ok || !slices.Contains(relation.TargetScopeTypes, s.Type) || s.Nested && !relation.Membership.AllowNestedScopes {
		return s, ontology.ScopeRelation{}, failure("invalid_params", "typed scope relation or traversal is not declared")
	}
	return s, relation, nil
}

func (b ScopeBudget) normalized() (ScopeBudget, error) {
	if b.MaxCandidates == 0 {
		b.MaxCandidates = defaultScopeCandidates
	}
	if b.MaxDepth == 0 {
		b.MaxDepth = defaultScopeDepth
	}
	if b.MaxWork == 0 {
		b.MaxWork = defaultScopeWork
	}
	if b.MaxCandidates < 1 || b.MaxCandidates > defaultScopeCandidates || b.MaxDepth < 1 || b.MaxDepth > defaultScopeDepth || b.MaxWork < 1 || b.MaxWork > defaultScopeWork {
		return ScopeBudget{}, failure("scope_too_large", "typed scope read budget is outside the certified bounds")
	}
	return b, nil
}

type scopeSelection struct {
	Rows       map[string]storedBead
	MemberIDs  map[string]bool
	Commitment string
}

// scopeSource compiles the protected ontology from the same reader that will
// supply membership rows. It intentionally refuses when a source or coverage
// certificate is unavailable instead of treating an empty index as no members.
func (s *Service) scopeSource(ctx context.Context, r driver.Reader, project string) (driver.Record, ontology.Snapshot, error) {
	locate := s.workflowOntologySource
	if locate == nil {
		locate = s.historicalOntology
	}
	if locate == nil {
		return driver.Record{}, ontology.Snapshot{}, failure("unsupported", "typed scope reads require an installed ontology source")
	}
	row, err := readOntologySource(ctx, r, locate, project)
	if err != nil {
		return driver.Record{}, ontology.Snapshot{}, err
	}
	if row == nil {
		return driver.Record{}, ontology.Snapshot{}, failure("unsupported", "typed scope reads require a protected ontology source")
	}
	snapshot, err := s.compiledOntology(ctx, r, row)
	if err != nil {
		return driver.Record{}, ontology.Snapshot{}, err
	}
	return *row, snapshot, nil
}

func scopeTarget(ctx context.Context, r driver.Reader, s ScopeSelector, effective ontology.Effective, decoder func(driver.Record) (pipelineDocument, error)) (driver.Record, pipelineDocument, error) {
	rows, err := r.Get(ctx, []model.Ref{model.RefByID(s.ID, model.Natural64(0))})
	if err != nil {
		return driver.Record{}, pipelineDocument{}, mapped(err)
	}
	if len(rows) != 1 {
		return driver.Record{}, pipelineDocument{}, failure("not_found", "typed scope node was not found")
	}
	return validateScopeTarget(rows[0], s, effective, decoder)
}

func validateScopeTarget(row driver.Record, s ScopeSelector, effective ontology.Effective, decoder func(driver.Record) (pipelineDocument, error)) (driver.Record, pipelineDocument, error) {
	if row.Kind != "bead" || row.Ref.ID != s.ID {
		return driver.Record{}, pipelineDocument{}, failure("not_found", "typed scope node was not found")
	}
	doc, err := decoder(row)
	if err != nil {
		return driver.Record{}, pipelineDocument{}, err
	}
	scopeType, ok := effective.ScopeType(s.Type)
	status, statusOK := doc.Fields["status"].(string)
	if doc.Archived || !ok || !statusOK || !effective.AdmitsScopeNode(scopeType, doc.Type, status) {
		return driver.Record{}, pipelineDocument{}, failure("not_found", "typed scope node is not active")
	}
	return row, doc, nil
}

// pipelineDocument keeps the scope helper independent of the concrete decoder
// used by current versus historical reads.
type pipelineDocument = pipeline.Document

// A migrated envelope has no project spelling. Its selected scope supplies
// the field and edge declarations used by both the published rank and Ready.
// Historical envelopes retain the contract selected by their stored project.
func (s *Service) scopedBeadDecoder(ctx context.Context, r driver.Reader, historical bool, selected ontology.Effective) func(driver.Record) (pipeline.Document, error) {
	retained := s.beadReadDecoder(ctx, r, historical)
	return scopeRecordDecoder(selected, retained, NewEnvelopeCheck(ctx, r, s.identityVerifier))
}

func scopeRecordDecoder(selected ontology.Effective, retained func(driver.Record) (pipeline.Document, error), check EnvelopeCheck) func(driver.Record) (pipeline.Document, error) {
	resolve := func(string) (ontology.Effective, error) { return selected, nil }
	return func(row driver.Record) (pipeline.Document, error) {
		if selected.BeforeFieldMigration(row.Revision) {
			return retained(row)
		}
		doc, err := decodeBeadWithContract(row, resolve)
		if err != nil {
			return doc, err
		}
		return doc, check(doc.Name, row.Revision)
	}
}

type scopeMembership struct {
	ids        []string
	commitment string
	decode     func(driver.Record) (pipeline.Document, error)
}

// Retained null receipts need the current target and certified membership
// digest. Read bodies only for queries that also evaluate the selected rows.
func (s *Service) readScopeMembership(ctx context.Context, r driver.Reader, project string, selector *ScopeSelector, budget ScopeBudget, historical bool) (scopeMembership, error) {
	if selector == nil {
		return scopeMembership{}, nil
	}
	if err := selector.Validate(); err != nil {
		return scopeMembership{}, err
	}
	budget, err := budget.normalized()
	if err != nil {
		return scopeMembership{}, err
	}
	source, snapshot, err := s.scopeSource(ctx, r, project)
	if err != nil {
		return scopeMembership{}, err
	}
	effective := snapshot.Effective(project)
	resolved, relation, err := selector.resolve(effective)
	if err != nil {
		return scopeMembership{}, err
	}
	selector = &resolved
	decoder := s.scopedBeadDecoder(ctx, r, historical, effective)
	target, _, err := scopeTarget(ctx, r, *selector, effective, decoder)
	if err != nil {
		return scopeMembership{}, err
	}

	ids := make([]string, 0)
	if selector.Nested {
		image, err := scopecoverage.ReadClosureBounded(ctx, r, source, snapshot, project, selector.Relation, selector.ID, scopeclosure.Limits{MaxDepth: budget.MaxDepth, MaxRows: budget.MaxCandidates, MaxWork: budget.MaxWork})
		if errors.Is(err, driver.ErrUnsupported) {
			return scopeMembership{}, failure("unsupported", "nested scope closure coverage is unavailable")
		}
		if errors.Is(err, scopeclosure.ErrBudget) {
			return scopeMembership{}, failure("scope_too_large", "nested scope exceeds the query budget")
		}
		if err != nil {
			return scopeMembership{}, err
		}
		for _, row := range image.Rows {
			ids = append(ids, row.Member)
		}
	} else {
		index, ok := ontology.ScopeMembershipIndex(relation)
		if !ok {
			return scopeMembership{}, failure("unsupported", "typed scope requires a certified declared property index")
		}
		indexed, ok := r.(driver.EdgePropertyIndexReader)
		if !ok {
			return scopeMembership{}, failure("unsupported", "typed scope property index reader is unavailable")
		}
		target := model.RefByID(selector.ID, model.Natural64(0))
		var after *model.Ref
		seen := map[string]bool{}
		for {
			remaining := min(budget.MaxCandidates, budget.MaxWork) - len(ids)
			if remaining <= 0 {
				return scopeMembership{}, failure("scope_too_large", "typed scope candidate budget exceeded")
			}
			limit := min(remaining, driver.SourceLinkMaxLimit)
			matches, more, err := indexed.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{OntologyDigest: snapshot.Digest(), Project: snapshot.EffectiveOverlay(project), Kind: relation.EdgeKind, Relation: selector.Relation, Index: index.Name, Target: &target, SourceAfter: after, Limit: limit})
			if err != nil {
				return scopeMembership{}, err
			}
			for _, match := range matches {
				if match.Source.ID == "" || seen[match.Source.ID] {
					continue
				}
				ids = append(ids, match.Source.ID)
				seen[match.Source.ID] = true
				next := match.Source
				after = &next
			}
			if !more {
				break
			}
			if after == nil {
				return scopeMembership{}, failure("internal_error", "property index page did not advance")
			}
		}
	}
	return scopeMembership{ids: ids, commitment: scopeCommitment(*selector, snapshot, target.Revision, ids), decode: decoder}, nil
}

func (s *Service) selectScope(ctx context.Context, r driver.Reader, project string, selector *ScopeSelector, budget ScopeBudget, historical bool) (scopeSelection, error) {
	if selector == nil {
		return scopeSelection{}, nil
	}
	selection, err := s.readScopeMembership(ctx, r, project, selector, budget, historical)
	if err != nil {
		return scopeSelection{}, err
	}
	ids := selection.ids
	if len(ids) == 0 {
		return scopeSelection{Rows: map[string]storedBead{}, MemberIDs: map[string]bool{}, Commitment: selection.commitment}, nil
	}
	slices.Sort(ids)
	refs := make([]model.Ref, len(ids))
	for i, id := range ids {
		refs[i] = model.RefByID(id, model.Natural64(0))
	}
	rows, err := r.Get(ctx, refs)
	if err != nil {
		return scopeSelection{}, mapped(err)
	}
	byID := make(map[string]driver.Record, len(rows))
	for _, row := range rows {
		if row.Kind != "bead" || row.Ref.Branch.IsZero() == false {
			return scopeSelection{}, failure("internal_error", "scope index returned a non-bead candidate")
		}
		byID[row.Ref.ID] = row
	}
	graph := make(map[string]storedBead, len(ids))
	for _, id := range ids {
		row, ok := byID[id]
		if !ok {
			if strings.HasPrefix(id, "workflow:") {
				continue
			}
			return scopeSelection{}, failure("internal_error", "scope index returned a missing candidate")
		}
		doc, err := selection.decode(row)
		if err != nil {
			return scopeSelection{}, err
		}
		graph[id] = storedBead{record: row, doc: doc}
	}
	members := make(map[string]bool, len(ids))
	for _, id := range ids {
		members[id] = true
	}
	return scopeSelection{Rows: graph, MemberIDs: members, Commitment: selection.commitment}, nil
}

// Direct item writes bind the stable selector and its budget in the request
// hash. Their selected item must still belong to that scope at publication
// and whenever the receipt is replayed.
func memberScopeIdentity(scope ScopeSelector, budget ScopeBudget) string {
	// These value types contain only strings, booleans and integers.
	raw, _ := json.Marshal(struct {
		Scope  ScopeSelector
		Budget ScopeBudget
	}{scope, budget})
	return model.CanonicalDigest(raw)
}

func (s *Service) withMemberScope(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, member model.Ref, scope ScopeSelector, budget ScopeBudget, replayOnly bool) context.Context {
	target := model.RefByID(scope.ID, model.Natural64(0))
	// Only an authenticated migration route can supply Writer grant context.
	authProject, _ := s.scopeProjects.Project(scope.ID)
	var authorize func(context.Context, driver.Reader) error
	if meta.Method == "bead.claimNext" && !replayOnly {
		authorize = func(ctx context.Context, r driver.Reader) error {
			return s.authorizeClaimNextScopeAt(ctx, by, r, *scope.Model())
		}
	}
	return pipeline.WithClaimScope(ctx, pipeline.ClaimScope{
		Member: member, Project: authProject, Scope: scope.Model(), Commitment: meta.ScopeCommitment, ReplayOnly: replayOnly, Authorize: authorize,
		Locks: []driver.LockKey{driver.GraphBlockingSentinelLock, {Kind: driver.LockRecord, Ref: &target}},
		Recheck: func(ctx context.Context, r driver.Reader) error {
			overlay := meta.Project
			if meta.Method == "bead.claim" && meta.Scope != nil {
				// Point writes use the Writer's modify grant. Resolve the
				// overlay without a separate scope-node read requirement,
				// on the same snapshot as the membership proof.
				_, node, err := s.scopeTargetAt(ctx, r, *scope.Model())
				if err != nil {
					return err
				}
				overlay = node.Overlay
			}
			return s.scopeContainsMember(ctx, r, overlay, scope, member.ID, budget)
		},
	})
}

// scopeContainsMember is the small final claim proof. It probes one member
// through the certified property index or closure, so claim rechecks do not
// rebuild the selected cohort.
func (s *Service) scopeContainsMember(ctx context.Context, r driver.Reader, project string, selector ScopeSelector, member string, budget ScopeBudget) error {
	if err := selector.Validate(); err != nil {
		return err
	}
	budget, err := budget.normalized()
	if err != nil {
		return err
	}
	source, snapshot, err := s.scopeSource(ctx, r, project)
	if err != nil {
		return err
	}
	effective := snapshot.Effective(project)
	selector, relation, err := selector.resolve(effective)
	if err != nil {
		return err
	}
	if _, _, err := scopeTarget(ctx, r, selector, effective, s.scopedBeadDecoder(ctx, r, false, effective)); err != nil {
		return err
	}
	if selector.Nested {
		image, err := scopecoverage.ReadClosureBounded(ctx, r, source, snapshot, project, selector.Relation, selector.ID, scopeclosure.Limits{MaxDepth: budget.MaxDepth, MaxRows: budget.MaxCandidates, MaxWork: budget.MaxWork})
		if errors.Is(err, scopeclosure.ErrBudget) {
			return failure("scope_too_large", "nested scope exceeds the query budget")
		}
		if err != nil {
			return err
		}
		for _, row := range image.Rows {
			if row.Member == member {
				return nil
			}
		}
		return failure("precondition_failed", "selected item is no longer in the typed scope")
	}
	index, ok := ontology.ScopeMembershipIndex(relation)
	if !ok {
		return failure("unsupported", "typed scope requires a certified declared property index")
	}
	indexed, ok := r.(driver.EdgePropertyIndexReader)
	if !ok {
		return failure("unsupported", "typed scope property index reader is unavailable")
	}
	sourceRef := model.RefByID(member, model.Natural64(0))
	targetRef := model.RefByID(selector.ID, model.Natural64(0))
	query := driver.EdgePropertyQuery{OntologyDigest: snapshot.Digest(), Project: snapshot.EffectiveOverlay(project), Kind: relation.EdgeKind, Relation: selector.Relation, Index: index.Name, Source: &sourceRef, Target: &targetRef, Limit: 1}
	rows, more, err := indexed.LookupEdgeProperty(ctx, query)
	if err != nil {
		return err
	}
	if more || len(rows) == 0 {
		return failure("precondition_failed", "selected item is no longer in the typed scope")
	}
	return nil
}

func scopeCommitment(selector ScopeSelector, snapshot ontology.Snapshot, targetRevision model.Revision, ids []string) string {
	ids = append([]string(nil), ids...)
	slices.Sort(ids)
	value := struct {
		Selector       ScopeSelector  `json:"selector"`
		Ontology       string         `json:"ontology"`
		TargetRevision model.Revision `json:"targetRevision"`
		IDs            []string       `json:"ids,omitempty"`
	}{selector, snapshot.Digest(), targetRevision, ids}
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return "scope:v1:" + hex.EncodeToString(sum[:])
}

// expandScopeDependencies fetches only the blocker and parent facts needed to
// evaluate readiness. It is deliberately bounded and never falls back to a
// whole-graph scan after certified membership has selected the candidates.
func (s *Service) expandScopeDependencies(ctx context.Context, r driver.Reader, graph map[string]storedBead, budget ScopeBudget, historical bool) (map[string]storedBead, error) {
	queue := make([]string, 0, len(graph))
	for id := range graph {
		queue = append(queue, id)
	}
	return s.expandScopeDependencyRoots(ctx, r, maps.Clone(graph), queue, budget, historical)
}

// Start at the supplied roots and reuse facts already loaded for this reader.
// Provider and core dependency expansion therefore share the same work bound.
func (s *Service) expandScopeDependencyRoots(ctx context.Context, r driver.Reader, seen map[string]storedBead, queue []string, budget ScopeBudget, historical bool) (map[string]storedBead, error) {
	var err error
	if budget, err = budget.normalized(); err != nil {
		return nil, err
	}
	if len(seen) > budget.MaxWork {
		return nil, failure("scope_too_large", "typed scope dependency work exceeded")
	}
	decoder := s.beadReadDecoder(ctx, r, historical)
	waitParents := map[string]model.Ref{}
	visited := make(map[string]bool, len(queue))
	for _, id := range queue {
		visited[id] = true
	}
	for depth := 0; len(queue) > 0; depth++ {
		if depth >= budget.MaxDepth {
			return nil, failure("scope_too_large", "typed scope dependency depth exceeded")
		}
		var refs []model.Ref
		var next []string
		enqueue := func(ref model.Ref) {
			if visited[ref.ID] {
				return
			}
			visited[ref.ID] = true
			if _, loaded := seen[ref.ID]; loaded {
				next = append(next, ref.ID)
			} else {
				refs = append(refs, ref)
			}
		}
		for _, id := range queue {
			row := seen[id]
			if row.doc.Parent != nil {
				enqueue(*row.doc.Parent)
			}
			for _, link := range row.doc.Links {
				switch link.Kind {
				case "blocks", "conditional-blocks", "waits-for", "parent-child":
					if link.TargetKind != model.LinkTargetExternal && link.To.IsID() && link.To.Branch.IsZero() {
						if link.Kind == "waits-for" {
							waitParents[link.To.ID] = link.To
						}
						enqueue(link.To)
					}
				}
			}
		}
		if len(seen)+len(refs) > budget.MaxWork {
			return nil, failure("scope_too_large", "typed scope dependency work exceeded")
		}
		if len(refs) != 0 {
			rows, err := r.Get(ctx, refs)
			if err != nil {
				return nil, mapped(err)
			}
			for _, record := range rows {
				if record.Kind != "bead" || !record.Ref.IsID() || !record.Ref.Branch.IsZero() {
					return nil, failure("internal_error", "scope dependency returned an invalid bead")
				}
				doc, err := decoder(record)
				if err != nil {
					return nil, err
				}
				seen[record.Ref.ID] = storedBead{record: record, doc: doc}
				next = append(next, record.Ref.ID)
			}
		}
		queue = next
	}
	for id, parent := range waitParents {
		if _, present := seen[id]; present {
			if err := s.addScopeWaitChildren(ctx, r, seen, parent, budget, historical); err != nil {
				return nil, err
			}
		}
	}
	return seen, nil
}

// A waits-for predicate consumes the statuses of every local child. Direct
// parents and retained parent-child links have independent index coverage.
func (s *Service) addScopeWaitChildren(ctx context.Context, r driver.Reader, graph map[string]storedBead, parent model.Ref, budget ScopeBudget, historical bool) error {
	budget, err := budget.normalized()
	if err != nil {
		return err
	}
	parents, ok := r.(driver.HierarchyChildrenReader)
	links, linked := r.(driver.InverseSourceLinksReader)
	if !ok || !linked {
		return failure("unsupported", "typed waits-for requires both child indexes")
	}
	remaining := budget.MaxWork - len(graph)
	if remaining < 0 {
		return failure("scope_too_large", "typed scope dependency work exceeded")
	}
	target := []model.Ref{parent}
	canonical, more, err := parents.HierarchyChildren(ctx, target, min(remaining, driver.HierarchyMaxLimit))
	if err != nil {
		return mapped(err)
	}
	if more {
		return failure("scope_too_large", "typed scope child lookup exceeds its bounded index page")
	}
	// A child can retain both representations. Avoid spending the remaining
	// budget on a second read of a known image when the exclusion vector fits.
	var excluded []model.Ref
	if len(canonical) <= driver.SourceLinkMaxExcluded {
		for _, child := range canonical {
			excluded = append(excluded, child.Ref)
		}
	}
	remaining -= len(canonical)
	legacy, more, err := links.InverseSourceLinks(ctx, target, []driver.IncomingLinkKind{driver.IncomingLinkParentChild}, excluded, min(remaining, driver.SourceLinkMaxLimit))
	if err != nil {
		return mapped(err)
	}
	if more {
		return failure("scope_too_large", "typed scope child lookup exceeds its bounded index page")
	}
	decode := s.beadReadDecoder(ctx, r, historical)
	for _, row := range append(canonical, legacy...) {
		if row.Kind != "bead" || driver.ValidateHierarchyRef(row.Ref) != nil {
			return failure("internal_error", "child index returned an invalid bead")
		}
		if _, present := graph[row.Ref.ID]; present {
			continue
		}
		doc, err := decode(row)
		if err != nil {
			return err
		}
		graph[row.Ref.ID] = storedBead{record: row, doc: doc}
	}
	return nil
}

func (s ScopeSelector) String() string {
	return fmt.Sprintf("%s/%s@%s", s.Type, s.ID, s.Relation)
}

// ScopeReadyAuthority authorizes indexed members on the same pinned reader
// and authenticated policy view used for selection. The finite ref set is an
// additional SQL restriction; other predicates use ordinary guarded Ready.
type ScopeReadyAuthority func(context.Context, driver.Reader, *scopemigration.PolicyView) (allow bool, refs []string, err error)

func (s *Service) SelectIndexedScopeReady(ctx context.Context, by model.PrincipalRef, req ReadyRequest, grouped bool, authorize ScopeReadyAuthority) (page BeadPage, groups map[string]int, err error) {
	if req.Scope == nil || req.claimNext {
		return BeadPage{}, nil, driver.ErrUnsupported
	}
	limit, err := pageOptions(req.Project, req.ViewID, req.Cursor, req.Filter, req.Limit)
	if err != nil {
		return BeadPage{}, nil, err
	}
	if err := validatePosition(req.Position); err != nil {
		return BeadPage{}, nil, err
	}
	filter := req.Filter
	if filter != nil && (filter.Parent != "" || filter.Priority != nil || filter.Unassigned ||
		len(filter.Labels)+len(filter.LabelsAny)+len(filter.ExcludeLabels)+len(filter.ExcludeTypes) != 0) {
		return BeadPage{}, nil, driver.ErrUnsupported
	}
	budget, err := req.ScopeBudget.normalized()
	if err != nil {
		return BeadPage{}, nil, err
	}
	if err := req.Scope.Validate(); err != nil {
		return BeadPage{}, nil, err
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return BeadPage{}, nil, err
	}
	// A result is publishable only after its content snapshot closes cleanly.
	defer func() {
		if closeErr := r.Close(); err == nil && closeErr != nil {
			if errors.Is(closeErr, driver.ErrUnsupported) {
				closeErr = failure("internal_error", "could not close the indexed Ready snapshot")
			}
			page, groups, err = BeadPage{}, nil, mapped(closeErr)
		}
	}()
	reader, ok := r.(driver.ScopeReadyReader)
	if !ok {
		return BeadPage{}, nil, driver.ErrUnsupported
	}
	var policy *scopemigration.PolicyView
	var snapshot ontology.Snapshot
	var cert scopecoverage.Certificate
	if authorize == nil {
		_, snapshot, cert, err = s.indexedScopeSource(ctx, r, req.Project)
	} else {
		policy, err = s.indexedScopePolicy(ctx, r, req.Project)
		if err == nil {
			snapshot, cert = policy.Ontology, policy.ReadyCoverage()
		}
	}
	if err != nil {
		return BeadPage{}, nil, err
	}
	if !cert.CoversReady() {
		return BeadPage{}, nil, driver.ErrUnsupported
	}
	now := s.now().UTC()
	if provider := s.workflowProvider(); provider != nil {
		now = provider.ScopeReadyTime()
		if err := provider.CheckScopeNamespace(ctx, s.lease.Lost(), cert.StoreID, cert.Incarnation, cert.WorkflowNamespace); err != nil {
			return BeadPage{}, nil, err
		}
	}
	effective := snapshot.Effective(req.Project)
	resolved, relation, err := req.Scope.resolve(effective)
	if err != nil {
		return BeadPage{}, nil, err
	}
	req.Scope = &resolved
	var index string
	if !req.Scope.Nested {
		selected, ok := ontology.ScopeMembershipIndex(relation)
		if !ok {
			return BeadPage{}, nil, driver.ErrUnsupported
		}
		index = selected.Name
	}
	decode := s.scopedBeadDecoder(ctx, r, false, effective)
	asOf := AsOf{Revision: *r.Snapshot().At, Incarnation: r.Snapshot().Incarnation}
	page = BeadPage{AsOf: asOf, Items: []Bead{}}
	query := driver.ScopeReadyQuery{
		Now:            now,
		Key:            driver.ScopeReadyKey{Overlay: snapshot.EffectiveOverlay(req.Project), Relation: req.Scope.Relation, Target: req.Scope.ID, Index: index, Nested: req.Scope.Nested},
		OntologyDigest: snapshot.Digest(), PublicationDigest: cert.PublicationDigest,
		MaxCandidates: budget.MaxCandidates, MaxWork: budget.MaxWork, MaxDepth: budget.MaxDepth,
		Limit: limit, Grouped: grouped,
	}
	offset := 0
	if req.Position != nil {
		pos := req.Position
		if pos.AsOf.Incarnation != asOf.Incarnation {
			return BeadPage{}, nil, mapped(driver.ErrIncarnationChanged{From: pos.AsOf.Incarnation, To: asOf.Incarnation})
		}
		comparison, err := pos.AsOf.Revision.Compare(asOf.Revision)
		if err != nil || comparison > 0 || pos.AsOf.Revision.IsZero() {
			return BeadPage{}, nil, failure("cursor_invalid", "invalid scope ready cursor revision")
		}
		query.After, err = driver.ParseScopeReadyPosition(pos.ScopeOrderToken)
		if err != nil {
			return BeadPage{}, nil, failure("cursor_invalid", "invalid scope ready keyset")
		}
		offset = pos.Offset
	}
	var target driver.Record
	if policy == nil {
		target, _, err = scopeTarget(ctx, r, *req.Scope, effective, decode)
	} else {
		// The policy authenticated this exact reader's migration marker.
		decode = scopeRecordDecoder(effective, s.beadReadDecoder(ctx, r, false), func(name string, revision model.Revision) error {
			return checkEnvelopeAtEpoch(name, revision, policy.MigrationRevision())
		})
		target, err = policy.ReadyTargetRecord(ctx, req.Scope.ID)
		if err != nil && !errors.Is(err, scopeclosure.ErrInvalid) {
			return BeadPage{}, nil, err
		}
		// Run policy before disclosing target validation or cursor details.
		allowed, refs, authErr := authorize(ctx, r, policy)
		if authErr != nil {
			return BeadPage{}, nil, authErr
		}
		if !allowed {
			if req.Position != nil {
				return BeadPage{}, nil, failure("cursor_invalid", "certified scope changed; restart paging")
			}
			return page, map[string]int{}, nil
		}
		query.Allowed = refs
		_, _, err = validateScopeTarget(target, *req.Scope, effective, decode)
	}
	if err != nil {
		var problem *model.Error
		if req.Position != nil && errors.As(err, &problem) && problem.Data.Code == "not_found" {
			return BeadPage{}, nil, failure("cursor_invalid", "typed scope is no longer active")
		}
		return BeadPage{}, nil, err
	}
	page.ScopeCommitment = scopeCommitment(*req.Scope, snapshot, target.Revision, []string{
		"publication:" + cert.PublicationDigest, "ready:" + cert.ReadyProjectionDigest,
		"overlay:" + req.Project,
	})
	if req.Position != nil && req.Position.ScopeCommitment != page.ScopeCommitment {
		return BeadPage{}, nil, failure("cursor_invalid", "certified scope changed; restart paging")
	}
	if filter != nil {
		query.Types, query.Resources = filter.Types, filter.Resources
	}
	selected, err := reader.SelectScopeReady(ctx, query)
	var budgetErr driver.ErrDescendantFilterLimit
	if errors.As(err, &budgetErr) {
		return BeadPage{}, nil, failure("scope_too_large", "typed scope exceeds the query budget")
	}
	if err != nil {
		return BeadPage{}, nil, err
	}
	if grouped {
		return page, selected.Groups, s.admit(ctx, by)
	}

	refs := make([]model.Ref, 0, len(selected.IDs))
	for _, id := range selected.IDs {
		refs = append(refs, model.RefByID(id, "0"))
	}
	rows, err := r.Get(ctx, refs)
	if err != nil {
		return BeadPage{}, nil, mapped(err)
	}
	if len(rows) != len(refs) {
		return BeadPage{}, nil, failure("internal_error", "certified scope ready row is missing")
	}
	for i, row := range rows {
		if row.Ref.ID != refs[i].ID || row.Kind != "bead" {
			return BeadPage{}, nil, failure("internal_error", "certified scope ready row differs from the index")
		}
		doc, err := decode(row)
		if err != nil {
			return BeadPage{}, nil, err
		}
		item, err := beadValue(storedBead{record: row, doc: doc})
		if err != nil {
			return BeadPage{}, nil, err
		}
		page.Items = append(page.Items, item)
	}
	if selected.More {
		token, err := selected.Last.Token()
		if err != nil {
			return BeadPage{}, nil, failure("internal_error", "certified scope ready page has an invalid keyset")
		}
		page.Next = &PagePosition{Offset: offset + len(page.Items), AsOf: asOf, ScopeCommitment: page.ScopeCommitment, ScopeOrderToken: token}
	}
	return page, nil, s.admit(ctx, by)
}

// A checkpoint-only write can advance the provider generation at the same
// core Head. Compare both against the reader that supplied the scope members.
func (s *Service) scopeCoversWorkflow(ctx context.Context, r driver.Reader, project string, head driver.CoreSnapshotExpectation, namespace driver.CheckpointExpectation) (bool, error) {
	_, _, cert, err := s.indexedScopeSource(ctx, r, project)
	if err != nil {
		return false, err
	}
	view := r.Snapshot()
	return view.At != nil && head.StoreID == cert.StoreID && head.Incarnation == view.Incarnation &&
		head.Head == *view.At && cert.CoversWorkflow(namespace), nil
}

func (s *Service) indexedScopePolicy(ctx context.Context, r driver.Reader, project string) (*scopemigration.PolicyView, error) {
	locate := s.workflowOntologySource
	if locate == nil {
		locate = s.historicalOntology
	}
	if locate == nil {
		return nil, driver.ErrUnsupported
	}
	ref, err := locate(project)
	if err != nil {
		return nil, err
	}
	if ref.Validate() != nil || !protectedOntologyRef(ref) {
		return nil, failure("invalid_params", "ontology source locator returned an unprotected branch-zero ID")
	}
	policy, err := s.identityVerifier.ReadyPolicyAt(ctx, r)
	if errors.Is(err, driver.ErrUnsupported) {
		return nil, err
	}
	if err != nil {
		// Match the guard's existing refusal for an unauthenticated policy.
		return nil, failure("authz_unavailable", "certified scope policy is unavailable")
	}
	if policy == nil {
		return nil, driver.ErrUnsupported
	}
	source, _ := policy.Source()
	if source.ID != ref.ID || !source.Branch.IsZero() {
		return nil, failure("authz_unavailable", "indexed Ready and scope policy use different ontology sources")
	}
	return policy, nil
}

// Indexed reads authenticate the protected source against the publication
// certificate. They do not need to load unrelated serialized closure images.
func (s *Service) indexedScopeSource(ctx context.Context, r driver.Reader, project string) (driver.Record, ontology.Snapshot, scopecoverage.Certificate, error) {
	locate := s.workflowOntologySource
	if locate == nil {
		locate = s.historicalOntology
	}
	if locate == nil {
		return driver.Record{}, ontology.Snapshot{}, scopecoverage.Certificate{}, driver.ErrUnsupported
	}
	row, err := readOntologySource(ctx, r, locate, project)
	if err != nil {
		return driver.Record{}, ontology.Snapshot{}, scopecoverage.Certificate{}, err
	}
	if row == nil {
		return driver.Record{}, ontology.Snapshot{}, scopecoverage.Certificate{}, driver.ErrUnsupported
	}
	source, err := ontology.DecodeSource(row.Body)
	if err != nil {
		return driver.Record{}, ontology.Snapshot{}, scopecoverage.Certificate{}, err
	}
	snapshot, issues := source.Candidate(row.Revision)
	if len(issues) != 0 || snapshot.MigrationRevision().IsZero() || source.CoverageRevision != nil && *source.CoverageRevision != row.Revision {
		return driver.Record{}, ontology.Snapshot{}, scopecoverage.Certificate{}, driver.ErrUnsupported
	}
	cert, err := scopecoverage.Read(ctx, r, *row, snapshot)
	return *row, snapshot, cert, err
}
