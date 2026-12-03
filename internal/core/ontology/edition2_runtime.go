package ontology

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// TransitionMethod is the provisional generalized-ontology V1 typed action
// route. It is the only method whose trusted WriteMeta.Action selects an
// edition-2 action and the only method that may change the status of an
// owned type.
const TransitionMethod = "node.transition"

// Provisional edition-2 refusal reasons. Each typed refusal of an owned-type
// write carries one of them as details.reason of its public error.
const (
	ReasonUnknownAction         = "unknown_action"
	ReasonEqualTransition       = "equal_transition"
	ReasonWrongSourceState      = "wrong_source_state"
	ReasonGuardFailed           = "guard_failed"
	ReasonSettlementAction      = "settlement_action"
	ReasonTypedActionRequired   = "typed_action_required"
	ReasonInitialStatusRequired = "initial_status_required"
	ReasonProtectedField        = "protected_field"
	ReasonCreateOnlyField       = "create_only_field"
	ReasonOwnedType             = "owned_type"
	// ReasonTransitionScope refuses a node.transition proposal that is not
	// exactly the dispatched status change of one existing owned node.
	ReasonTransitionScope = "transition_scope"
	// ReasonActionContext refuses trusted typed-action context outside
	// node.transition.
	ReasonActionContext = "typed_action_context"
)

// Edition-2 field refusal codes (edition2.FieldError.Code) that classify a
// typed field value error rather than a touched path.
const (
	fieldUnknown         = "unknown_field"
	fieldInvalidValue    = "invalid_field_value"
	fieldMissingRequired = "missing_required_field"
)

// edition2ReservedFields are the host-reserved field keys of every owned
// type. The sealed decision, epoch, duty, workload and gate binding belong to
// the protected writer, so an ordinary write that touches one refuses even
// when the layer does not declare it.
var edition2ReservedFields = []string{"decision", "duty", "epoch", "gate", "workload"}

// Edition2ReservedPath reports whether path ("fields.<key>") is one of the
// host-reserved paths protected on every owned type.
func Edition2ReservedPath(path string) bool {
	key, ok := strings.CutPrefix(path, "fields.")
	return ok && contains(edition2ReservedFields, key)
}

// Edition2SettlementAction reports whether action settles a gate: it is the
// on_success or on_failure action of the attestation policy bound to the
// owned (gate) type. Only gate settlement may dispatch it; node.transition
// refuses it.
func (e Effective) Edition2SettlementAction(typ, action string) bool {
	t, ok := e.edition2.Type(typ)
	if !ok || t.AttestationPolicy == "" || action == "" {
		return false
	}
	policy, ok := e.edition2.Policy(t.AttestationPolicy)
	return ok && (action == policy.OnSuccess || action == policy.OnFailure)
}

// Edition2Transition dispatches one typed action against the stored record
// of an existing node and returns the action's default target. The stored
// record alone decides: guards evaluate its status and typed fields, never
// the proposal. Refusals, in order: an unowned type or undeclared action
// (invalid_params unknown_action), a settlement-only action (protected_record
// settlement_action), a stored status equal to the target (precondition_failed
// equal_transition), a stored status outside the action's sources
// (precondition_failed wrong_source_state) and the first guard that is not
// True (ontology_guard_failed guard_failed).
func (e Effective) Edition2Transition(stored BeadState, action string) (string, []Violation) {
	if !e.Edition2Owns(stored.Type) {
		return "", unknownActionViolation(action)
	}
	if e.Edition2SettlementAction(stored.Type, action) {
		return "", edition2Violation("protected_record", ReasonSettlementAction, "status", "a settlement action is applied only by gate settlement")
	}
	_, target, err := e.edition2.Dispatch(stored.Type, action, edition2.Row{Status: stored.Status, Fields: stored.Fields})
	if err != nil {
		return "", dispatchViolations(err, action)
	}
	return target, nil
}

// Edition2Details returns the public error details of a typed owned-type
// refusal: reason, plus action for unknown_action, guard for guard_failed,
// path for a touched protected or create-only path and field (the bare field
// key) for a typed field value refusal. It returns nil for an edition-1
// violation, whose details stay unchanged.
func Edition2Details(v Violation) map[string]any {
	if v.Reason == "" {
		return nil
	}
	details := map[string]any{"reason": v.Reason}
	switch v.Reason {
	case ReasonUnknownAction:
		details["action"] = v.Action
	case ReasonGuardFailed:
		details["guard"] = string(v.Guard)
	case ReasonProtectedField, ReasonCreateOnlyField, fieldUnknown, fieldInvalidValue, fieldMissingRequired,
		edition2.FieldImmutable, edition2.FieldServer, edition2.FieldOwned:
		if v.Path != "" {
			details["path"] = v.Path
		} else if key, ok := strings.CutPrefix(v.Field, "fields."); ok {
			details["field"] = key
		}
	}
	return details
}

func edition2Violation(code model.ErrorCode, reason, field, message string) []Violation {
	return []Violation{{Code: code, Field: field, Message: message, Reason: reason}}
}

func unknownActionViolation(action string) []Violation {
	return []Violation{{Code: "invalid_params", Field: "action", Message: "the node type declares no such typed action", Reason: ReasonUnknownAction, Action: action}}
}

func typedActionRequired() []Violation {
	return edition2Violation("ontology_use_slot_verb", ReasonTypedActionRequired, "status", "an owned type changes status only through node.transition")
}

func initialStatusRequired() []Violation {
	return edition2Violation("invalid_params", ReasonInitialStatusRequired, "status", "an owned type is created in its workflow's initial status")
}

func transitionScope(message string) []Violation {
	return edition2Violation("invalid_params", ReasonTransitionScope, "status", message)
}

func touchedPathViolation(reason, path, message string) []Violation {
	return []Violation{{Code: "protected_record", Field: path, Message: message, Reason: reason, Path: path}}
}

// dispatchViolations maps an edition2.Dispatch refusal to its typed error.
// Any other error is a catalog defect, never a refusal of the request.
func dispatchViolations(err error, action string) []Violation {
	var refusal *edition2.DispatchError
	if !errors.As(err, &refusal) {
		return []Violation{{Code: "internal_error", Field: "action", Message: "typed action dispatch failed"}}
	}
	switch refusal.Code {
	case "unknown_type", "unknown_action":
		return unknownActionViolation(action)
	case "equal_transition":
		return edition2Violation("precondition_failed", ReasonEqualTransition, "status", refusal.Message)
	case "wrong_source_state":
		return edition2Violation("precondition_failed", ReasonWrongSourceState, "status", refusal.Message)
	case "guard_failed":
		return []Violation{{Code: "ontology_guard_failed", Guard: GuardKind(refusal.Guard), Message: refusal.Message, Reason: ReasonGuardFailed}}
	default:
		return []Violation{{Code: "internal_error", Field: "action", Message: "typed action dispatch failed"}}
	}
}

// fieldViolations maps an edition2 ValidateCreate/ValidateUpdate refusal:
// unknown_field is ontology_unknown_field, every other field code is
// invalid_params, and details carry the code as reason with the field key.
func fieldViolations(err error) []Violation {
	var refusal *edition2.FieldError
	if !errors.As(err, &refusal) {
		return []Violation{{Code: "internal_error", Field: "fields", Message: "typed field validation failed"}}
	}
	code := model.ErrorCode("invalid_params")
	if refusal.Code == fieldUnknown {
		code = "ontology_unknown_field"
	}
	field := "type"
	if refusal.Field != "" {
		field = "fields." + refusal.Field
	}
	return []Violation{{Code: code, Field: field, Message: refusal.Message, Reason: refusal.Code}}
}

// edition2Defaults supplies the typed default of every absent defaulted
// field of an owned type. Protected and host-reserved fields are never
// materialized by an ordinary create: only their writer stores them, and an
// absent field already reads as its typed default.
func edition2Defaults(t edition2.Type, fields map[string]any) []Violation {
	keys := make([]string, 0, len(t.Fields))
	for key := range t.Fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		field := t.Fields[key]
		if _, present := fields[key]; present || len(field.Default) == 0 || field.Write == edition2.WriteProtected || contains(edition2ReservedFields, key) {
			continue
		}
		decoder := json.NewDecoder(bytes.NewReader(field.Default))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return invalid("fields."+key, "invalid typed default")
		}
		fields[key] = value
	}
	return nil
}

// edition2Fields returns the fields the layer governs: every field except
// the edition-1 core name field, unless the layer itself declares that key.
func edition2Fields(t edition2.Type, fields map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for key, value := range fields {
		if _, declared := t.Fields[key]; key == Edition2CoreNameField && !declared {
			continue
		}
		out[key] = value
	}
	return out
}

// coreNameViolations checks the edition-1 core name field of an owned type
// the layer does not declare: when present it must be a string.
func coreNameViolations(t edition2.Type, fields map[string]any) []Violation {
	if _, declared := t.Fields[Edition2CoreNameField]; declared {
		return nil
	}
	value, present := fields[Edition2CoreNameField]
	if _, ok := value.(string); present && !ok {
		return []Violation{{Code: "invalid_params", Field: "fields." + Edition2CoreNameField, Message: "the core name must be a string", Reason: fieldInvalidValue}}
	}
	return nil
}

func touchedStatus(paths model.FieldSet) bool {
	for _, path := range paths {
		if path == "status" || path == "fields.status" {
			return true
		}
	}
	return false
}

// touchedFieldViolations refuses the first request-touched path, in sorted
// order, that is host-reserved or declared protected (protected_field) and,
// for an existing node, then the first one declared create-only
// (create_only_field). A touch refuses even when a later operation of the
// same request restored the stored value.
func touchedFieldViolations(t edition2.Type, touched model.FieldSet, existing bool) []Violation {
	paths := append([]string(nil), touched...)
	sort.Strings(paths)
	for _, path := range paths {
		key, ok := strings.CutPrefix(path, "fields.")
		if !ok || key == "" {
			continue
		}
		if contains(edition2ReservedFields, key) || t.Fields[key].Write == edition2.WriteProtected {
			return touchedPathViolation(ReasonProtectedField, path, "an ordinary write cannot touch a protected field")
		}
	}
	if !existing {
		return nil
	}
	for _, path := range paths {
		key, ok := strings.CutPrefix(path, "fields.")
		if ok && t.Fields[key].Write == edition2.WriteCreateOnly {
			return touchedPathViolation(ReasonCreateOnlyField, path, "a create-only field cannot change after creation")
		}
	}
	return nil
}

func sameFieldSet(before, after map[string]any) bool {
	if len(before) != len(after) {
		return false
	}
	for key, value := range after {
		old, present := before[key]
		if !present || !sameValue(old, value) {
			return false
		}
	}
	return true
}

// validateEdition2 governs every change of an owned type, every retype into
// or out of one, every node.transition and every write carrying a typed
// action. It reports routed=false for any other change, which therefore
// keeps the edition-1 rules unchanged.
func validateEdition2(e Effective, before, after *BeadState, method string, facts GuardFacts) (bool, []Violation) {
	transition := method == TransitionMethod
	ownedBefore := before != nil && e.Edition2Owns(before.Type)
	ownedAfter := e.Edition2Owns(after.Type)
	if !transition && facts.Action == "" && !ownedBefore && !ownedAfter {
		return false, nil
	}
	if facts.Action != "" && !transition {
		return true, edition2Violation("invalid_params", ReasonActionContext, "action", "a typed action requires node.transition")
	}
	if before != nil && before.Type != after.Type && (ownedBefore || ownedAfter) {
		return true, edition2Violation("protected_record", ReasonOwnedType, "type", "a node cannot be retyped into or out of an owned type")
	}
	if transition {
		return true, validateEdition2Transition(e, before, after, facts)
	}
	if _, slot := SlotForMethod(method); slot || isGateMethod(method) {
		return true, typedActionRequired()
	}
	t, _ := e.edition2.Type(after.Type)
	if before == nil {
		return true, validateEdition2Create(e, t, after, facts)
	}
	return true, validateEdition2Update(e, t, before, after, facts)
}

// validateEdition2Transition admits exactly the dispatched status change of
// one existing owned node: the target is recomputed from the stored record
// and nothing else may change.
func validateEdition2Transition(e Effective, before, after *BeadState, facts GuardFacts) []Violation {
	if before == nil {
		if !e.Edition2Owns(after.Type) {
			return unknownActionViolation(facts.Action)
		}
		return transitionScope("node.transition requires an existing node")
	}
	target, violations := e.Edition2Transition(*before, facts.Action)
	if len(violations) != 0 {
		return violations
	}
	if after.Status != target {
		return transitionScope("node.transition must enter the dispatched target status")
	}
	if before.Project != after.Project || !sameFieldSet(before.Fields, after.Fields) {
		return transitionScope("node.transition changes only the dispatched status")
	}
	for _, path := range facts.RequestTouched {
		if strings.HasPrefix(path, "fields.") && path != "fields.status" {
			return transitionScope("node.transition changes only the dispatched status")
		}
	}
	return nil
}

func validateEdition2Create(e Effective, t edition2.Type, after *BeadState, facts GuardFacts) []Violation {
	if facts.TargetStatus != nil || touchedStatus(facts.RequestTouched) {
		return initialStatusRequired()
	}
	if initial, ok := e.InitialStatus(after.Type); !ok || after.Status != initial {
		return initialStatusRequired()
	}
	if violations := touchedFieldViolations(t, facts.RequestTouched, false); len(violations) != 0 {
		return violations
	}
	if _, err := e.edition2.ValidateCreate(t.Key, edition2Fields(t, after.Fields)); err != nil {
		return fieldViolations(err)
	}
	return coreNameViolations(t, after.Fields)
}

func validateEdition2Update(e Effective, t edition2.Type, before, after *BeadState, facts GuardFacts) []Violation {
	if before.Status != after.Status || touchedStatus(facts.RequestTouched) || hasPath(facts.Touched, "status") || hasPath(facts.Touched, "fields.status") {
		return typedActionRequired()
	}
	if violations := touchedFieldViolations(t, facts.RequestTouched, true); len(violations) != 0 {
		return violations
	}
	if err := e.edition2.ValidateUpdate(t.Key, edition2Fields(t, before.Fields), edition2Fields(t, after.Fields)); err != nil {
		return fieldViolations(err)
	}
	return coreNameViolations(t, after.Fields)
}
