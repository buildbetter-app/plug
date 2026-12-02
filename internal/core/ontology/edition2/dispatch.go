package edition2

import (
	"fmt"
	"slices"
)

// Dispatch refusal codes of a node.transition request.
const (
	DispatchUnknownType      = "unknown_type"
	DispatchUnknownAction    = "unknown_action"
	DispatchWrongSourceState = "wrong_source_state"
	DispatchEqualTransition  = "equal_transition"
	DispatchGuardFailed      = "guard_failed"
)

// DispatchError is a typed node.transition refusal. For guard_failed, Guard
// names the first guard in declaration order that did not evaluate True.
type DispatchError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Guard   string `json:"guard,omitempty"`
}

func (e *DispatchError) Error() string { return e.Code + ": " + e.Message }

func dispatchError(code, format string, args ...any) *DispatchError {
	return &DispatchError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Dispatch selects one typed action for a node.transition request against
// the stored row of a node of typeKey and returns the action and its default
// target. It refuses with a *DispatchError, in this order: a type the catalog
// does not declare, an action the type's workflow does not declare, a stored
// status equal to the default target, a stored status outside the action's
// sources, and the first guard (in declaration order) that evaluates False
// or Unknown. Dispatch never consults the action's obligation; the protected
// writer checks it separately. Any other error reports a catalog whose guard
// is not linked to the type, never a refusal of the request itself. The
// returned Action is a deep copy: modifying it cannot change the catalog.
func (c *Catalog) Dispatch(typeKey, action string, row Row) (Action, string, error) {
	if _, ok := c.Type(typeKey); !ok {
		return Action{}, "", dispatchError(DispatchUnknownType, "type %q is not declared by the catalog", typeKey)
	}
	a, ok := c.Action(typeKey, action)
	if !ok {
		return Action{}, "", dispatchError(DispatchUnknownAction, "type %q has no action %q", typeKey, action)
	}
	if row.Status == a.Default {
		return Action{}, "", dispatchError(DispatchEqualTransition, "action %q would transition %q to itself", action, row.Status)
	}
	if !a.Admits(row.Status) {
		return Action{}, "", dispatchError(DispatchWrongSourceState, "action %q does not admit source status %q", action, row.Status)
	}
	for _, id := range a.Guards {
		guard, ok := c.Guards[id]
		if !ok {
			return Action{}, "", fmt.Errorf("edition2: guard %q of action %q is not compiled", id, action)
		}
		value, err := c.EvalPredicate(typeKey, guard, row)
		if err != nil {
			return Action{}, "", fmt.Errorf("edition2: guard %q of action %q: %w", id, action, err)
		}
		if value != True {
			refusal := dispatchError(DispatchGuardFailed, "guard %q of action %q is %s", id, action, value)
			refusal.Guard = id
			return Action{}, "", refusal
		}
	}
	return cloneAction(a), a.Default, nil
}

// cloneAction deep-copies a compiled action: its status and guard lists and
// its obligation no longer share memory with the catalog.
func cloneAction(a Action) Action {
	a.From = slices.Clone(a.From)
	a.Targets = slices.Clone(a.Targets)
	a.Guards = slices.Clone(a.Guards)
	if a.Obligation != nil {
		obligation := *a.Obligation
		obligation.WorkloadFields = slices.Clone(obligation.WorkloadFields)
		a.Obligation = &obligation
	}
	return a
}
