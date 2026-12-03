package gateattest

import (
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Wire codes of the attestation track's refusals. The model and wire error
// catalogs are closed, so every refusal uses an existing code and
// classifies itself in details.reason and details.class. Every refusal is
// typed (*model.Error), credential-free, not retryable unchanged, and
// returned before anything is staged, so it writes nothing.
const (
	CodeForbidden             model.ErrorCode = "forbidden"
	CodeNotFound              model.ErrorCode = "not_found"
	CodePreconditionFailed    model.ErrorCode = "precondition_failed"
	CodeHumanPresenceRequired model.ErrorCode = "human_presence_required"
	CodeIdempotencyKeyReused  model.ErrorCode = "idempotency_key_reused"
	CodeInvalidParams         model.ErrorCode = "invalid_params"
	CodeUnauthenticated       model.ErrorCode = "unauthenticated"
)

// Reason is the closed details.reason of a refusal this package constructs.
type Reason string

const (
	// ReasonAttestPermit: the gate is visible to the caller, who holds no
	// attest permit for (gate type, project, statement, issuer).
	ReasonAttestPermit Reason = "attest_permit"
	// ReasonIneligible: the policy does not count the caller's submission;
	// details.class names the ineligibility class.
	ReasonIneligible Reason = "ineligible"

	// Precondition reasons (precondition_failed).
	ReasonEpochMismatch          Reason = "epoch_mismatch"
	ReasonEpochSettled           Reason = "epoch_settled"
	ReasonDuplicateObservation   Reason = "duplicate_observation"
	ReasonExclusiveGroupConflict Reason = "exclusive_group_conflict"
	ReasonPolicyChanged          Reason = "policy_changed"
	ReasonPolicyUnsupported      Reason = "policy_unsupported"
	ReasonTallyFull              Reason = "tally_full"
	ReasonExpectation            Reason = "expectation"

	// ReasonObligationUnsatisfied is the ordinary track's obligation refusal
	// reason; details.class says why the decision cannot be consumed.
	ReasonObligationUnsatisfied Reason = "obligation_unsatisfied"
	// ReasonPresenceLeaf: a counted leaf requires a present human and the
	// request carries no humanPresence proof (class required).
	ReasonPresenceLeaf Reason = "presence_leaf"
)

// PresenceClassRequired is the presence refusal class of a submission that
// needs a present human and carries no proof. The presence track's own
// refusals (missing, replayed, stale, wrong) pass through unchanged.
const PresenceClassRequired = "required"

// ObligationClass classifies an unsatisfied decision obligation.
type ObligationClass string

const (
	ObligationDecisionMissing ObligationClass = "decision_missing"
	ObligationDecisionFailed  ObligationClass = "decision_failed"
	ObligationConsumed        ObligationClass = "consumed"
	ObligationMismatch        ObligationClass = "mismatch"
	ObligationPositiveLapsed  ObligationClass = "positive_lapsed"
)

// Valid reports whether c is a declared obligation class.
func (c ObligationClass) Valid() bool {
	switch c {
	case ObligationDecisionMissing, ObligationDecisionFailed, ObligationConsumed, ObligationMismatch, ObligationPositiveLapsed:
		return true
	}
	return false
}

// Valid reports whether c is a declared ineligibility class.
func (c Class) Valid() bool {
	switch c {
	case ClassIssuer, ClassInstallation, ClassStatementClass, ClassPrincipalType, ClassField, ClassMembership,
		ClassCollapseUnsupported, ClassDutyUnknown, ClassExcluded, ClassInactive:
		return true
	}
	return false
}

// precondition reports whether r is a plain precondition_failed reason.
func (r Reason) precondition() bool {
	switch r {
	case ReasonEpochMismatch, ReasonEpochSettled, ReasonDuplicateObservation, ReasonExclusiveGroupConflict,
		ReasonPolicyChanged, ReasonPolicyUnsupported, ReasonTallyFull, ReasonExpectation:
		return true
	}
	return false
}

// obligationMessage is the ordinary track's message for its obligation
// refusal (gatestate.ObligationUnsatisfied), so both refuse alike.
const obligationMessage = "obligated action requires a sealed successful gate decision"

// refusal builds one typed, non-retryable refusal.
func refusal(code model.ErrorCode, message, hint string, details map[string]any) *model.Error {
	return &model.Error{Message: message, Data: model.ErrorData{Code: code, Hint: hint, Details: details}, NotRetryable: true}
}

// RefusePermit refuses a caller who can see the gate but holds no attest
// permit: forbidden with details.reason attest_permit.
func RefusePermit() error {
	return refusal(CodeForbidden, "attestation is not permitted", "the caller holds no attest permit for this gate statement",
		map[string]any{"reason": string(ReasonAttestPermit)})
}

// RefuseIneligible refuses a submission the policy does not count:
// forbidden with details.reason ineligible and details.class. An undeclared
// class is an internal error, never a refusal.
func RefuseIneligible(class Class) error {
	if !class.Valid() {
		return fmt.Errorf("gateattest: undeclared ineligibility class %q", class)
	}
	return refusal(CodeForbidden, "the caller is not eligible to attest this statement", "the caller is not eligible to attest this statement",
		map[string]any{"reason": string(ReasonIneligible), "class": string(class)})
}

// RefuseNotFound is the one refusal for an unknown gate, a gate hidden from
// the caller without disclosure, and a node that is not a gate: not_found
// with no hint or details, so the three are indistinguishable.
func RefuseNotFound() error {
	return refusal(CodeNotFound, "gate was not found", "", nil)
}

// RefusePrecondition refuses with precondition_failed and one of the plain
// precondition reasons. Any other reason is an internal error.
func RefusePrecondition(reason Reason) error {
	if !reason.precondition() {
		return fmt.Errorf("gateattest: %q is not a precondition reason", reason)
	}
	return refusal(CodePreconditionFailed, "attestation precondition failed", preconditionHint(reason),
		map[string]any{"reason": string(reason)})
}

func preconditionHint(reason Reason) string {
	switch reason {
	case ReasonEpochMismatch:
		return "the gate is not at the requested epoch"
	case ReasonEpochSettled:
		return "the gate epoch is already settled"
	case ReasonDuplicateObservation:
		return "the caller already attested this statement in this epoch"
	case ReasonExclusiveGroupConflict:
		return "the caller already attested another statement of this exclusive group"
	case ReasonPolicyChanged:
		return "the gate's sealed policy is not available"
	case ReasonPolicyUnsupported:
		return "the gate's policy needs a feature this version does not support"
	case ReasonTallyFull:
		return "the gate epoch holds the maximum number of observations"
	default:
		return "an expectation did not hold"
	}
}

// RefuseObligation refuses an obligated subject action whose sealed
// decision cannot be consumed: precondition_failed with details.reason
// obligation_unsatisfied (the ordinary track's shape) and details.class.
// The hint never names a gate, workload value or duty actor.
func RefuseObligation(class ObligationClass) error {
	if !class.Valid() {
		return fmt.Errorf("gateattest: undeclared obligation class %q", class)
	}
	return refusal(CodePreconditionFailed, obligationMessage, obligationHint(class),
		map[string]any{"reason": string(ReasonObligationUnsatisfied), "class": string(class)})
}

func obligationHint(class ObligationClass) string {
	switch class {
	case ObligationDecisionMissing:
		return "no sealed decision exists for this action's gate epoch"
	case ObligationDecisionFailed:
		return "the sealed decision is not a success"
	case ObligationConsumed:
		return "the sealed decision was already consumed"
	case ObligationMismatch:
		return "the sealed decision does not match this action"
	default:
		return "a contributor to the sealed decision is no longer active"
	}
}

// RefusePresenceRequired refuses a submission a presence-requiring leaf
// would count but which carries no humanPresence proof:
// human_presence_required with details {class: required, reason:
// presence_leaf}, the presence track's refusal shape.
func RefusePresenceRequired() error {
	return refusal(CodeHumanPresenceRequired, "human presence check required", "",
		map[string]any{"class": PresenceClassRequired, "reason": string(ReasonPresenceLeaf)})
}

// RefuseIdempotencyKeyReused refuses a changed request under a key the same
// caller already used for this method.
func RefuseIdempotencyKeyReused() error {
	return refusal(CodeIdempotencyKeyReused, "idempotency key was used with different parameters", "", nil)
}

// RefuseInvalidParams refuses a malformed request. hint must be safe to
// disclose: it describes the request, never stored state.
func RefuseInvalidParams(hint string) error {
	return refusal(CodeInvalidParams, "invalid attestation params", hint, nil)
}

// RefuseUnauthenticated refuses a request whose resolved caller is not the
// authenticated principal.
func RefuseUnauthenticated() error {
	return refusal(CodeUnauthenticated, "authentication required", "", nil)
}

// Refusal is the classification of a typed refusal: its wire code and its
// details.reason and details.class when present. Reason and Class keep
// pass-through values from other tracks (for example the presence track's
// classes or a fence's stop reason) as they are.
type Refusal struct {
	Code   model.ErrorCode
	Reason Reason
	Class  string
	Hint   string
}

// RefusalOf classifies the typed refusal in err's chain. It reports false
// for an untyped error, for any code outside this track's closed refusal
// codes, and for details whose reason or class is not a string.
func RefusalOf(err error) (Refusal, bool) {
	var failure *model.Error
	if !errors.As(err, &failure) || failure == nil {
		return Refusal{}, false
	}
	switch failure.Data.Code {
	case CodeForbidden, CodeNotFound, CodePreconditionFailed, CodeHumanPresenceRequired,
		CodeIdempotencyKeyReused, CodeInvalidParams, CodeUnauthenticated:
	default:
		return Refusal{}, false
	}
	out := Refusal{Code: failure.Data.Code, Hint: failure.Data.Hint}
	if raw, ok := failure.Data.Details["reason"]; ok {
		reason, isString := raw.(string)
		if !isString {
			return Refusal{}, false
		}
		out.Reason = Reason(reason)
	}
	if raw, ok := failure.Data.Details["class"]; ok {
		class, isString := raw.(string)
		if !isString {
			return Refusal{}, false
		}
		out.Class = class
	}
	return out, true
}
