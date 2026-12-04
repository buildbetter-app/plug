package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

type Reader struct {
	Log           Log
	Materializer  Materializer
	Authorization Authorization
	Scopes        ScopeResolver
}

// PreparedScope owns the binding used for both cursor validation and replay.
type PreparedScope struct {
	head     Head
	by       model.PrincipalRef
	selector ScopeSelector
	read     ScopeRead
	digest   string
}

func (s *PreparedScope) Digest() string {
	if s == nil {
		return ""
	}
	return s.digest
}

func (s *PreparedScope) Commitment() ScopeCommitment {
	if s == nil {
		return ScopeCommitment{}
	}
	return s.read.Commitment
}

func (s *PreparedScope) Match(ctx context.Context, event model.DurableEvent) (ScopeMatch, error) {
	if s == nil || s.read.Match == nil {
		return ScopeMatch{}, ErrResourceAuthorization
	}
	return s.read.Match(ctx, event)
}

func (r *Reader) PrepareScope(ctx context.Context, by model.PrincipalRef, selector ScopeSelector, head Head) (*PreparedScope, error) {
	if _, err := model.EffectiveScope(ctx, &selector); err != nil {
		return nil, err
	}
	ctx = model.WithScope(ctx, selector)
	if r.Scopes == nil {
		return nil, ErrResourceAuthorization
	}
	principal, err := clonePrincipal(by)
	if err != nil {
		return nil, err
	}
	read, err := r.Scopes(ctx, principal, selector, head)
	if err != nil {
		return nil, err
	}
	digest, err := read.Commitment.Digest()
	if err != nil {
		return nil, err
	}
	if read.Match == nil {
		return nil, ErrResourceAuthorization
	}
	bindingPrincipal, err := clonePrincipal(by)
	if err != nil {
		return nil, err
	}
	return &PreparedScope{head: head, by: bindingPrincipal, selector: selector, read: read, digest: digest}, nil
}

type ReadRequest struct {
	After     Position
	Principal model.PrincipalRef
	Filter    Filter
	Limit     int
	// WholeChangesets is for projections, which may not acknowledge a prefix.
	WholeChangesets   bool
	Changesets        int
	OneChangeset      bool
	WatchDependencies bool
	Scope             *PreparedScope
}

type Group struct {
	Revision model.Revision
	Time     time.Time
	Events   []model.Event
	End      Position
}
type Page struct {
	Groups       []Group
	Position     Position
	Boundary     string
	ScopeTrigger *model.DurableEvent `json:"-"`
}

func (p Page) Events() []model.Event {
	result := []model.Event{}
	for _, group := range p.Groups {
		result = append(result, group.Events...)
	}
	return result
}

func (r *Reader) Read(ctx context.Context, req ReadRequest) (Page, error) {
	page := Page{Position: req.After}
	if r.Log == nil || r.Materializer == nil || r.Authorization == nil {
		return page, fmt.Errorf("event reader requires log, materializer and authorization")
	}
	if req.Limit < 1 || req.Limit > 1000 {
		return page, fmt.Errorf("event limit must be 1..1000")
	}
	if req.Changesets == 0 {
		req.Changesets = 64
	}
	if req.Changesets < 1 || req.Changesets > 1000 {
		return page, fmt.Errorf("changeset limit must be 1..1000")
	}
	selector, err := EffectiveScope(ctx, req.Filter.Scope)
	if err != nil {
		return page, err
	}
	req.Filter.Scope = selector
	if selector != nil {
		ctx = model.WithScope(ctx, *selector)
	}
	var head Head
	scope := req.Scope
	if scope != nil {
		principal, err := clonePrincipal(req.Principal)
		if err != nil {
			return page, err
		}
		if req.Filter.Scope == nil || scope.selector != *req.Filter.Scope || !reflect.DeepEqual(scope.by, principal) {
			return page, ErrCursorInvalid
		}
		head = scope.head
	} else {
		head, err = r.Log.Head(ctx)
		if err != nil {
			return page, err
		}
	}
	if req.After.Incarnation == "" {
		if !req.After.Revision.IsZero() || !req.After.Index.IsZero() {
			return page, ErrCursorInvalid
		}
		req.After.Incarnation = head.Incarnation
		page.Position = req.After
	}
	if err := req.After.Validate(); err != nil {
		return page, err
	}
	if req.After.Incarnation != head.Incarnation {
		return page, &BoundaryError{Code: "incarnation_changed", From: req.After.Incarnation, Head: head, Reason: "failover"}
	}
	cmp, err := CompareNatural(req.After.Revision, head.Floor)
	if err != nil {
		return page, err
	}
	if cmp < 0 {
		return page, &BoundaryError{Code: "cursor_expired", From: req.After.Incarnation, Head: head, Reason: "history_floor"}
	}
	cmp, err = CompareNatural(req.After.Revision, head.Revision)
	if err != nil {
		return page, err
	}
	if cmp > 0 {
		return page, &BoundaryError{Code: "cursor_invalid", From: req.After.Incarnation, Head: head, Reason: "checkpoint"}
	}
	if req.Filter.Scope != nil && scope == nil {
		scope, err = r.PrepareScope(ctx, req.Principal, *req.Filter.Scope, head)
		if err != nil {
			return page, err
		}
	}
	materializer := r.Materializer
	if bound, ok := materializer.(HeadMaterializer); ok {
		materializer = bound.AtHead(head)
	}
	scanLimit := req.Changesets
	if !req.After.Revision.IsZero() && scanLimit == 1 {
		// Rereading the acknowledged revision consumes a scan slot. Keep
		// room for its successor so a one-changeset page can advance.
		scanLimit++
	}
	sets, err := r.Log.Scan(ctx, req.After, scanLimit)
	if err != nil {
		return page, err
	}
	if !req.After.Revision.IsZero() && (len(sets) == 0 || !equalNatural(sets[0].Revision, req.After.Revision)) {
		return page, ErrCursorInvalid
	}
	previous := req.After.Revision
	visible := 0
	for si, set := range sets {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		cmp, err = CompareNatural(set.Revision, previous)
		if err != nil || set.Incarnation != head.Incarnation || set.Revision.IsZero() || cmp < 0 || (si > 0 && cmp == 0) {
			return page, fmt.Errorf("invalid committed changeset order")
		}
		cutover := set.Kind == model.ChangesetMigration && len(set.Chain) > 0 && set.Chain[0] == model.ScopeMigrationClass
		if scope != nil || cutover {
			order, err := CompareNatural(set.Revision, head.Revision)
			if err != nil {
				return page, err
			}
			if order > 0 {
				break
			}
		}
		previous = set.Revision
		if err := set.ValidateEvents(); err != nil {
			return page, fmt.Errorf("invalid committed event plan: %w", err)
		}
		count := len(set.Changes)
		if set.Events != nil {
			count = len(set.Events)
		}
		start := 0
		if equalNatural(set.Revision, req.After.Revision) {
			index, err := req.After.Index.Uint64()
			if err != nil || (count > 0 && index >= uint64(count)) || (count == 0 && index != 0) {
				return page, ErrCursorInvalid
			}
			start = int(index) + 1
		}
		group := Group{Revision: set.Revision, Time: set.Time, Events: []model.Event{}, End: page.Position}
		// Empty changesets are durable receipts. Their scan marker is index 0;
		// they advance delivery without inventing a graph event.
		if count == 0 {
			group.End = Position{Incarnation: set.Incarnation, Revision: set.Revision}
			page.Position = group.End
		}
		if verifier, ok := r.Materializer.(InternalChangeVerifier); ok && start < count {
			internal, err := verifier.VerifyInternalChanges(ctx, set)
			if err != nil {
				return page, err
			}
			if internal {
				group.End = Position{Incarnation: set.Incarnation, Revision: set.Revision, Index: model.Natural64(uint64(count - 1))}
				page.Position = group.End
				start = count
			}
		}
		boundary := ""
		splitBoundaries := req.WatchDependencies && (scope != nil || cutover)
		for i := start; i < count; i++ {
			position := Position{Incarnation: set.Incarnation, Revision: set.Revision, Index: model.Natural64(uint64(i))}
			notice := set.Events != nil && set.Events[i].Type == model.EventDependencyConditionUnmet
			if notice {
				allowed, err := r.noticeReadable(ctx, req.Principal, set.Events[i])
				if err != nil {
					return page, err
				}
				if !allowed {
					group.End, page.Position = position, position
					continue
				}
			}
			var durable model.DurableEvent
			var validate ImageValidation
			if m, ok := materializer.(ReadMaterializer); ok {
				durable, validate, err = m.MaterializeForRead(ctx, set, i)
			} else {
				durable, err = materializer.Materialize(ctx, set, i)
			}
			if notice && errors.Is(err, ErrNoticeUnavailable) || set.Events == nil && (set.Kind == model.ChangesetMigration || set.Kind == model.ChangesetRestore) && errors.Is(err, ErrInternalChange) {
				group.End, page.Position = position, position
				continue
			}
			if err != nil {
				return page, err
			}
			if set.Events != nil {
				d := set.Events[i]
				if durable.Type != d.Type || durable.Resource != d.Resource.Kind+"/"+d.Resource.Ref.ID ||
					!reflect.DeepEqual(durable.Details, d.Details) || !reflect.DeepEqual(durable.SetBy, d.Provenance.SetBy) ||
					!reflect.DeepEqual(durable.Chain, d.Provenance.Chain) || !reflect.DeepEqual(durable.Cause, d.Provenance.Cause) ||
					!reflect.DeepEqual(durable.Principal, set.Principal) || durable.Derived != (set.Kind == model.ChangesetDerived) || (notice && len(durable.Changed) != 0) {
					return page, fmt.Errorf("materialized event differs from committed descriptor")
				}
			} else if durable.Type == model.EventDependencyConditionUnmet {
				return page, fmt.Errorf("condition notice requires a committed descriptor")
			}
			durable.EventPosition = eventPosition(position)
			protected, err := cloneDurable(durable)
			if err != nil {
				return page, fmt.Errorf("invalid materialized event: %w", err)
			}
			principal, err := clonePrincipal(req.Principal)
			if err != nil {
				return page, err
			}
			visibility, err := r.Authorization.Read(ctx, principal, protected)
			if err != nil {
				return page, err
			}
			var event model.Event
			joint := notice || IsStandaloneEdge(durable) || IsScopeEdgeEvent(durable)
			if joint && (visibility.Redacted || !reflect.DeepEqual(visibility.Before, durable.Before) || !reflect.DeepEqual(visibility.After, durable.After)) {
				visibility.Readable = false
			}
			if visibility.Readable && IsScopeEdgeEvent(durable) {
				visibility.Readable, err = ScopeEdgeReadable(ctx, r.Authorization, req.Principal, durable)
				if err != nil {
					return page, err
				}
			}
			if visibility.Readable {
				if validate != nil {
					if err := validate(visibility.Before != nil, visibility.After != nil); err != nil {
						return page, err
					}
				}
				authorized, err := ProjectEvent(durable, visibility)
				if err != nil {
					return page, err
				}
				event = model.Event{Category: model.EventDurable, Durable: &authorized}
			} else if !joint && visibility.PreviouslyVisible {
				event = model.Event{Category: model.EventControl, Control: &model.ControlEvent{EventPosition: eventPosition(position), Type: model.EventVisibilityLost, Resource: durable.Resource, Details: model.VisibilityLostDetails{Reason: "authorization_changed"}}}
			}
			member := scope == nil || event.Control != nil && visibility.PreviouslyVisible
			trigger := false
			if scope != nil && event.Durable != nil {
				match, err := scope.Match(ctx, *event.Durable)
				if err != nil {
					return page, err
				}
				member, trigger = match.Member, match.Reset && req.WatchDependencies
			}
			accepted := member && (event.Durable != nil || event.Control != nil) && req.Filter.accepts(event)
			nextBoundary := eventBoundary(durable.Type)
			if visible > 0 && (splitBoundaries && nextBoundary != "" || trigger && !accepted) {
				page.Groups = append(page.Groups, group)
				return page, nil
			}
			if accepted {
				group.Events = append(group.Events, event)
				visible++
			}
			group.End, page.Position = position, position
			if trigger {
				page.Groups = append(page.Groups, group)
				page.Boundary, page.ScopeTrigger = "view_changed", event.Durable
				return page, nil
			}
			if nextBoundary != "" {
				boundary = nextBoundary
				if splitBoundaries {
					page.Groups = append(page.Groups, group)
					page.Boundary = boundary
					return page, nil
				}
			}
			if visible >= req.Limit && !req.WholeChangesets {
				page.Groups = append(page.Groups, group)
				page.Boundary = boundary
				return page, nil
			}
		}
		page.Groups = append(page.Groups, group)
		if req.OneChangeset && !samePosition(group.End, req.After) {
			page.Boundary = boundary
			return page, nil
		}
		if boundary != "" {
			page.Boundary = boundary
			return page, nil
		}
		if visible >= req.Limit {
			return page, nil
		}
	}
	return page, nil
}

func eventBoundary(kind model.DurableEventType) string {
	switch kind {
	case model.EventOntologyApplied:
		return "ontology_changed"
	case model.EventPluginApplied:
		return "policy_changed"
	case model.EventViewSaved:
		return "view_changed"
	case model.EventViewDeleted:
		return "view_deleted"
	default:
		return ""
	}
}

func (r *Reader) noticeReadable(ctx context.Context, principal model.PrincipalRef, descriptor model.EventDescriptor) (bool, error) {
	authorization, ok := r.Authorization.(ResourceAuthorization)
	if !ok {
		return false, ErrResourceAuthorization
	}
	resources, err := descriptor.RequiredResources()
	if err != nil {
		return false, err
	}
	for _, resource := range resources {
		principal, err := clonePrincipal(principal)
		if err != nil {
			return false, err
		}
		visibility, err := authorization.ReadResource(ctx, principal, resource)
		if err != nil {
			return false, err
		}
		if !visibility.Readable || visibility.Redacted {
			return false, nil
		}
	}
	return true, nil
}

// Principal strings are values; sponsors and JSON caveats must be copied for
// each policy callback so one callback cannot change a later check's identity.
func clonePrincipal(principal model.PrincipalRef) (model.PrincipalRef, error) {
	if principal.Sponsor == nil && principal.Caveats == nil {
		return principal, nil
	}
	raw, err := json.Marshal(principal)
	if err != nil {
		return model.PrincipalRef{}, err
	}
	var copied model.PrincipalRef
	if err := json.Unmarshal(raw, &copied); err != nil {
		return model.PrincipalRef{}, err
	}
	return copied, nil
}

// The authorization port and returned pages each receive owned JSON values.
// Typed details, provenance maps/chains and images must never alias log data or
// a policy callback's mutable arguments/results. The model codec keeps numbers
// exact and validates the closed event envelope on both sides of masking.
func cloneDurable(event model.DurableEvent) (model.DurableEvent, error) {
	raw, err := json.Marshal(model.Event{Durable: &event})
	if err != nil {
		return model.DurableEvent{}, err
	}
	var copied model.Event
	if err := json.Unmarshal(raw, &copied); err != nil {
		return model.DurableEvent{}, err
	}
	return *copied.Durable, nil
}
