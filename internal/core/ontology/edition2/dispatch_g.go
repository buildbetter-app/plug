package edition2

import (
	"errors"
	"slices"
)

// Additional Format-G dispatch refusal codes.
const (
	DispatchInvalidTarget = "invalid_target"
	DispatchArchived      = "archived_definition"
)

// DispatchResult is the outcome of an admitted DispatchG invocation.
type DispatchResult struct {
	Action  Action
	Target  string
	Effects []Effect
}

// MethodResolution is the selected target status and binding for a method
// call resolved through ResolveMethod.
type MethodResolution struct {
	Method  string
	Action  string
	Target  string
	Binding MethodBinding
}

// GuardFailure records one failing guard occurrence in declaration order.
type GuardFailure struct {
	GuardID string
	Op      PredicateOp
	Truth   Truth
	Missing bool
}

// TransitionDecision is the full outcome of ValidateTransitionG.
type TransitionDecision struct {
	Allowed            bool
	Matched            bool
	Settlement         bool
	FailedGuards       []GuardFailure
	MissingObservation bool
}

// ActiveScope reports whether a node of nodeType in status is an active member
// of scopeTypeKey. Archived scope types, node types, workflows, or statuses
// never admit an active selector.
func (c *Catalog) ActiveScope(scopeTypeKey, nodeType, status string) bool {
	if c == nil {
		return false
	}
	st, ok := c.ScopeTypes[scopeTypeKey]
	if !ok || st.Archived || st.NodeType != nodeType {
		return false
	}
	t, ok := c.Types[nodeType]
	if !ok || t.Archived {
		return false
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok || w.Archived {
		return false
	}
	s, ok := c.Statuses[status]
	if !ok || s.Archived {
		return false
	}
	return contains(w.Statuses, status) && contains(st.Active.StatusIn, status)
}

// DispatchG selects and validates a Format-G typed action transition for row
// of typeKey, supporting explicit target selection, omitted-from active
// expansion, action guards, ordered target_guards, and effect planning.
// Missing fact observations return *MissingObservationError directly.
func (c *Catalog) DispatchG(typeKey, actionKey string, targetStatus *string, row Row, facts FactSource) (DispatchResult, error) {
	t, ok := c.Type(typeKey)
	if !ok || t.Archived {
		return DispatchResult{}, dispatchError(DispatchUnknownType, "type %q is not an active declared type", typeKey)
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok || w.Archived {
		return DispatchResult{}, dispatchError(DispatchArchived, "workflow %q of type %q is unavailable", t.Workflow, typeKey)
	}
	a, ok := w.Actions[actionKey]
	if !ok {
		return DispatchResult{}, dispatchError(DispatchUnknownAction, "type %q has no action %q", typeKey, actionKey)
	}
	target := a.Default
	if targetStatus != nil {
		if !contains(a.Targets, *targetStatus) {
			return DispatchResult{}, dispatchError(DispatchInvalidTarget, "target status %q is not in targets of action %q", *targetStatus, actionKey)
		}
		target = *targetStatus
	}
	if s, ok := c.Statuses[target]; !ok || s.Archived {
		return DispatchResult{}, dispatchError(DispatchInvalidTarget, "target status %q is archived or undeclared", target)
	}
	if row.Status == target {
		return DispatchResult{}, dispatchError(DispatchEqualTransition, "action %q would transition %q to itself", actionKey, row.Status)
	}
	admittedSource := false
	if a.FromOmitted {
		s, ok := c.Statuses[row.Status]
		admittedSource = ok && !s.Archived && contains(w.Statuses, row.Status)
	} else {
		admittedSource = contains(a.From, row.Status)
	}
	if !admittedSource {
		return DispatchResult{}, dispatchError(DispatchWrongSourceState, "action %q does not admit source status %q", actionKey, row.Status)
	}
	// Evaluate action guards in declaration order.
	for _, id := range a.Guards {
		guard, ok := c.Guards[id]
		if !ok {
			return DispatchResult{}, dispatchError(DispatchGuardFailed, "guard %q of action %q is not compiled", id, actionKey)
		}
		val, err := c.EvalPredicateWithFacts(typeKey, guard, row, facts)
		if err != nil {
			return DispatchResult{}, err
		}
		if val != True {
			refusal := dispatchError(DispatchGuardFailed, "guard %q of action %q is %s", id, actionKey, val)
			refusal.Guard = id
			return DispatchResult{}, refusal
		}
	}
	// Evaluate matching target_guards in declaration order.
	for _, rule := range w.TargetGuards {
		if !targetGuardMatches(c, w, rule, row.Status, target) {
			continue
		}
		for _, id := range rule.Guards {
			guard, ok := c.Guards[id]
			if !ok {
				return DispatchResult{}, dispatchError(DispatchGuardFailed, "target guard %q is not compiled", id)
			}
			val, err := c.EvalPredicateWithFacts(typeKey, guard, row, facts)
			if err != nil {
				return DispatchResult{}, err
			}
			if val != True {
				refusal := dispatchError(DispatchGuardFailed, "target guard %q for %q->%q is %s", id, row.Status, target, val)
				refusal.Guard = id
				return DispatchResult{}, refusal
			}
		}
	}
	effects := planActionEffects(w, a, row.Status, target, false)
	return DispatchResult{
		Action:  cloneActionG(a),
		Target:  target,
		Effects: effects,
	}, nil
}

// ResolveMethod resolves the target status for a compatibility RPC method (or
// native node.create on non-compatibility Format-G catalogs).
func (c *Catalog) ResolveMethod(typeKey, method string, targetStatus *string) (MethodResolution, error) {
	t, ok := c.Type(typeKey)
	if !ok || t.Archived {
		return MethodResolution{}, dispatchError(DispatchUnknownType, "type %q is unknown or archived", typeKey)
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok || w.Archived {
		return MethodResolution{}, dispatchError(DispatchArchived, "workflow %q is unknown or archived", t.Workflow)
	}
	mb := MethodBinding{Selector: MethodSelectorExactCreate}
	if c.Compatibility != nil {
		lw, ok := c.Compatibility.Workflows[t.Workflow]
		if !ok {
			return MethodResolution{}, dispatchError(DispatchUnknownAction, "no compatibility binding for workflow %q", t.Workflow)
		}
		mb, ok = lw.Methods[method]
		if !ok {
			return MethodResolution{}, dispatchError(DispatchUnknownAction, "method %q is not bound for workflow %q", method, t.Workflow)
		}
	} else if method != "node.create" {
		return MethodResolution{}, dispatchError(DispatchUnknownAction, "method %q requires compatibility bindings or node.transition", method)
	}
	switch mb.Selector {
	case MethodSelectorExactCreate:
		if targetStatus == nil {
			if c.Statuses[w.Initial].Archived {
				return MethodResolution{}, dispatchError(DispatchInvalidTarget, "initial status %q is archived", w.Initial)
			}
			return MethodResolution{Method: method, Target: w.Initial, Binding: mb}, nil
		}
		req := *targetStatus
		valid := false
		switch {
		case c.Compatibility != nil:
			valid = contains(w.StateSets["create"], req) && !c.Statuses[req].Archived
		case w.Creation != nil:
			valid = contains(w.Creation.Targets, req) && !c.Statuses[req].Archived
		default:
			valid = req == w.Initial && !c.Statuses[req].Archived
		}
		if !valid {
			return MethodResolution{}, dispatchError(DispatchInvalidTarget, "create target %q is not admitted", req)
		}
		return MethodResolution{Method: method, Target: req, Binding: mb}, nil

	case MethodSelectorExactAction, MethodSelectorDefaultOnly:
		a, ok := w.Actions[mb.Action]
		if !ok {
			return MethodResolution{}, dispatchError(DispatchUnknownAction, "action %q is not declared", mb.Action)
		}
		if targetStatus == nil {
			if c.Statuses[a.Default].Archived {
				return MethodResolution{}, dispatchError(DispatchInvalidTarget, "default target %q is archived", a.Default)
			}
			return MethodResolution{Method: method, Action: mb.Action, Target: a.Default, Binding: mb}, nil
		}
		req := *targetStatus
		if mb.Selector != MethodSelectorExactAction || !contains(a.Targets, req) || c.Statuses[req].Archived {
			return MethodResolution{}, dispatchError(DispatchInvalidTarget, "target %q is not admitted for method %q", req, method)
		}
		return MethodResolution{Method: method, Action: mb.Action, Target: req, Binding: mb}, nil

	default:
		return MethodResolution{}, dispatchError(DispatchUnknownAction, "unsupported method selector %q", mb.Selector)
	}
}

// ValidateTransitionG evaluates transition guards in declaration order for
// compatibility method calls (including initial/noninitial create, release
// reopen lowering, strict same-state rejection, and guarded close settlement)
// as well as native G creation.
func (c *Catalog) ValidateTransitionG(typeKey, method, from, to string, row Row, facts FactSource, allowSettlement bool) (TransitionDecision, error) {
	t, ok := c.Type(typeKey)
	if !ok || t.Archived {
		return TransitionDecision{}, dispatchError(DispatchUnknownType, "type %q is unknown or archived", typeKey)
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok || w.Archived {
		return TransitionDecision{}, dispatchError(DispatchArchived, "workflow %q is unknown or archived", t.Workflow)
	}
	if !contains(w.Statuses, to) || c.Statuses[to].Archived {
		return TransitionDecision{Allowed: false}, nil
	}

	if method == "bead.create" || method == "node.create" {
		if to == w.Initial {
			return TransitionDecision{Allowed: true, Matched: true}, nil
		}
		from = w.Initial
		var dec TransitionDecision
		if w.Creation != nil {
			for _, id := range w.Creation.Guards {
				if err := c.evalTransitionGuard(typeKey, id, row, facts, &dec); err != nil {
					return TransitionDecision{}, err
				}
			}
		}
		if err := c.evalTargetGuardsAccumulate(typeKey, w, from, to, row, facts, &dec); err != nil {
			return TransitionDecision{}, err
		}
		dec.Allowed = dec.Matched && len(dec.FailedGuards) == 0
		return dec, nil
	}

	if c.Compatibility == nil {
		return TransitionDecision{}, dispatchError(DispatchUnknownAction, "method %q requires compatibility bindings", method)
	}
	lw, ok := c.Compatibility.Workflows[t.Workflow]
	if !ok {
		return TransitionDecision{}, dispatchError(DispatchUnknownAction, "workflow %q has no compatibility binding", t.Workflow)
	}
	mb, ok := lw.Methods[method]
	if !ok {
		return TransitionDecision{}, dispatchError(DispatchUnknownAction, "method %q is not bound for workflow %q", method, t.Workflow)
	}
	a, ok := w.Actions[mb.Action]
	if !ok {
		return TransitionDecision{}, dispatchError(DispatchUnknownAction, "action %q is not declared", mb.Action)
	}
	settle := allowSettlement && from == to && mb.SameState == SameStateGuardedSettlement
	if !settle && (!contains(a.From, from) || from == to) {
		return TransitionDecision{Allowed: false}, nil
	}
	dec := TransitionDecision{Settlement: settle}
	for _, id := range a.Guards {
		if err := c.evalTransitionGuard(typeKey, id, row, facts, &dec); err != nil {
			return TransitionDecision{}, err
		}
	}
	if err := c.evalTargetGuardsAccumulate(typeKey, w, from, to, row, facts, &dec); err != nil {
		return TransitionDecision{}, err
	}
	dec.Allowed = (settle || dec.Matched) && len(dec.FailedGuards) == 0
	return dec, nil
}

func (c *Catalog) evalTargetGuardsAccumulate(typeKey string, w Workflow, from, to string, row Row, facts FactSource, dec *TransitionDecision) error {
	for _, rule := range w.TargetGuards {
		if !targetGuardMatches(c, w, rule, from, to) {
			continue
		}
		dec.Matched = true
		for _, id := range rule.Guards {
			if err := c.evalTransitionGuard(typeKey, id, row, facts, dec); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Catalog) evalTransitionGuard(typeKey, id string, row Row, facts FactSource, dec *TransitionDecision) error {
	guard, ok := c.Guards[id]
	if !ok {
		return dispatchError(DispatchGuardFailed, "guard %q is not compiled", id)
	}
	val, err := c.EvalPredicateWithFacts(typeKey, guard, row, facts)
	if err != nil {
		var missing *MissingObservationError
		if errors.As(err, &missing) {
			dec.MissingObservation = true
			dec.FailedGuards = append(dec.FailedGuards, GuardFailure{GuardID: id, Op: guard.Op, Truth: Unknown, Missing: true})
			return nil
		}
		return err
	}
	if val != True {
		dec.FailedGuards = append(dec.FailedGuards, GuardFailure{GuardID: id, Op: guard.Op, Truth: val})
	}
	return nil
}

func targetGuardMatches(c *Catalog, w Workflow, rule TargetGuard, from, to string) bool {
	if rule.To != to {
		return false
	}
	if len(rule.From) == 0 {
		// In translated predecessor rules omitted From includes archived
		// historical sources and same-state close settlement. In general G
		// documents omitted From covers active workflow sources.
		if c.Compatibility != nil {
			return contains(w.Statuses, from)
		}
		return contains(w.Statuses, from) && !c.Statuses[from].Archived
	}
	return contains(rule.From, from)
}

// PlanEffects computes the ordered Effects admitted for a transition on
// typeKey under method (or action name on non-compatibility catalogs).
func (c *Catalog) PlanEffects(typeKey, method, from, to string, newReason bool) ([]Effect, error) {
	t, ok := c.Type(typeKey)
	if !ok {
		return nil, dispatchError(DispatchUnknownType, "type %q is not declared", typeKey)
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok {
		return nil, dispatchError(DispatchArchived, "workflow %q is not declared", t.Workflow)
	}
	actionKey := method
	if c.Compatibility != nil {
		lw, ok := c.Compatibility.Workflows[t.Workflow]
		if !ok {
			return nil, dispatchError(DispatchUnknownAction, "no compatibility workflow for %q", t.Workflow)
		}
		mb, ok := lw.Methods[method]
		if !ok {
			return nil, dispatchError(DispatchUnknownAction, "method %q is not bound for workflow %q", method, t.Workflow)
		}
		if mb.Action == "" {
			return nil, nil
		}
		actionKey = mb.Action
	}
	a, ok := w.Actions[actionKey]
	if !ok {
		return nil, dispatchError(DispatchUnknownAction, "action %q is not declared", actionKey)
	}
	return planActionEffects(w, a, from, to, newReason), nil
}

// PlanEffectOps returns just the ordered op names from PlanEffects.
func (c *Catalog) PlanEffectOps(typeKey, method, from, to string, newReason bool) ([]string, error) {
	effects, err := c.PlanEffects(typeKey, method, from, to, newReason)
	if err != nil {
		return nil, err
	}
	if len(effects) == 0 {
		return nil, nil
	}
	ops := make([]string, len(effects))
	for i, ef := range effects {
		ops[i] = ef.Op
	}
	return ops, nil
}

func planActionEffects(w Workflow, a Action, from, to string, newReason bool) []Effect {
	var result []Effect
	for _, ef := range a.Effects {
		include := false
		switch ef.When {
		case WhenChanged:
			include = from != to
		case WhenFirstSuccess:
			include = from != to && !contains(w.StateSets["success"], from)
		case WhenNewReason:
			include = newReason
		case WhenAdmitted:
			include = true
		}
		if include {
			result = append(result, ef)
		}
	}
	return result
}

func cloneActionG(a Action) Action {
	a = cloneAction(a)
	a.Effects = slices.Clone(a.Effects)
	return a
}
