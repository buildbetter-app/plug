package gateattest

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// refusalCase is one constructed refusal and its exact expected shape on
// the closed catalog: JSON-RPC code, data.code and data.details.
type refusalCase struct {
	name    string
	err     error
	rpc     int
	code    model.ErrorCode
	details map[string]any
	reason  Reason
	class   string
}

func refusalCases() []refusalCase {
	cases := []refusalCase{
		{"forbidden attest_permit", RefusePermit(), -32004, CodeForbidden, map[string]any{"reason": "attest_permit"}, ReasonAttestPermit, ""},
		{"not_found", RefuseNotFound(), -32000, CodeNotFound, nil, "", ""},
		{"human_presence_required required", RefusePresenceRequired(), -32051, CodeHumanPresenceRequired,
			map[string]any{"class": "required", "reason": "presence_leaf"}, ReasonPresenceLeaf, "required"},
		{"idempotency_key_reused", RefuseIdempotencyKeyReused(), -32020, CodeIdempotencyKeyReused, nil, "", ""},
		{"invalid_params", RefuseInvalidParams("statement is required"), -32602, CodeInvalidParams, nil, "", ""},
		{"unauthenticated", RefuseUnauthenticated(), -32001, CodeUnauthenticated, nil, "", ""},
	}
	for _, class := range []Class{ClassPrincipalType, ClassField, ClassMembership, ClassExcluded, ClassInactive, ClassIssuer,
		ClassInstallation, ClassStatementClass, ClassDutyUnknown, ClassCollapseUnsupported} {
		cases = append(cases, refusalCase{"forbidden ineligible " + string(class), RefuseIneligible(class), -32004, CodeForbidden,
			map[string]any{"reason": "ineligible", "class": string(class)}, ReasonIneligible, string(class)})
	}
	for _, reason := range []Reason{ReasonEpochMismatch, ReasonEpochSettled, ReasonDuplicateObservation, ReasonExclusiveGroupConflict,
		ReasonPolicyChanged, ReasonPolicyUnsupported, ReasonTallyFull, ReasonExpectation} {
		cases = append(cases, refusalCase{"precondition_failed " + string(reason), RefusePrecondition(reason), -32014, CodePreconditionFailed,
			map[string]any{"reason": string(reason)}, reason, ""})
	}
	for _, class := range []ObligationClass{ObligationDecisionMissing, ObligationDecisionFailed, ObligationConsumed, ObligationMismatch, ObligationPositiveLapsed} {
		cases = append(cases, refusalCase{"precondition_failed obligation_unsatisfied " + string(class), RefuseObligation(class), -32014, CodePreconditionFailed,
			map[string]any{"reason": "obligation_unsatisfied", "class": string(class)}, ReasonObligationUnsatisfied, string(class)})
	}
	return cases
}

func TestRefusalShapes(t *testing.T) {
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	cases := refusalCases()
	if len(cases) != 6+10+8+5 {
		t.Fatalf("%d refusal cases", len(cases))
	}
	for _, tc := range cases {
		var typed *model.Error
		if !errors.As(tc.err, &typed) {
			t.Errorf("%s: %T is not a typed refusal", tc.name, tc.err)
			continue
		}
		if typed.Data.Code != tc.code || typed.Data.Code.Validate() != nil || !typed.NotRetryable || typed.Data.Retryable {
			t.Errorf("%s: code %s retryable=%v notRetryable=%v", tc.name, typed.Data.Code, typed.Data.Retryable, typed.NotRetryable)
		}
		if !reflect.DeepEqual(typed.Data.Details, tc.details) {
			t.Errorf("%s: details %v, want %v", tc.name, typed.Data.Details, tc.details)
		}
		if typed.Message == "" {
			t.Errorf("%s: no message", tc.name)
		}
		// The data encodes on the closed model catalog.
		if _, err := json.Marshal(typed.Data); err != nil {
			t.Errorf("%s: data does not encode: %v", tc.name, err)
		}
		// Classification survives wrapping.
		for _, err := range []error{tc.err, fmt.Errorf("attempt 2: %w", tc.err)} {
			got, ok := RefusalOf(err)
			want := Refusal{Code: tc.code, Reason: tc.reason, Class: tc.class, Hint: typed.Data.Hint}
			if !ok || got != want {
				t.Errorf("%s: RefusalOf = %+v, %v; want %+v", tc.name, got, ok, want)
			}
		}
		// The transport maps it to the catalog entry with details intact and
		// no retry, and the mapped error validates against the catalog.
		mapped := catalog.MapError(fmt.Errorf("wrapped: %w", tc.err))
		if mapped.Code != tc.rpc || mapped.Data.Code != string(tc.code) || mapped.Data.Retryable || mapped.Data.Hint != typed.Data.Hint ||
			!reflect.DeepEqual(mapped.Data.Details, tc.details) {
			t.Errorf("%s: mapped to %d %+v", tc.name, mapped.Code, mapped.Data)
		}
		if err := catalog.ValidateError(mapped); err != nil {
			t.Errorf("%s: mapped error fails the catalog schema: %v", tc.name, err)
		}
	}
}

func TestRefusalNotFoundIndistinguishable(t *testing.T) {
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	// Unknown, hidden and non-gate targets all refuse with this one value,
	// so the bytes a caller sees cannot tell them apart.
	first, second := RefuseNotFound(), RefuseNotFound()
	a, _ := json.Marshal(catalog.MapError(first))
	b, _ := json.Marshal(catalog.MapError(second))
	if string(a) != string(b) {
		t.Errorf("not_found bytes differ:\n%s\n%s", a, b)
	}
	if string(a) != `{"code":-32000,"message":"resource not found","data":{"code":"not_found","retryable":false}}` {
		t.Errorf("not_found carries more than its code: %s", a)
	}
}

func TestRefusalUndeclaredInputsFailClosed(t *testing.T) {
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"ineligible class":              RefuseIneligible("vip"),
		"empty ineligible class":        RefuseIneligible(""),
		"ineligible as precondition":    RefusePrecondition(ReasonIneligible),
		"obligation as precondition":    RefusePrecondition(ReasonObligationUnsatisfied),
		"permit as precondition":        RefusePrecondition(ReasonAttestPermit),
		"presence leaf as precondition": RefusePrecondition(ReasonPresenceLeaf),
		"unknown precondition":          RefusePrecondition("stale_epoch"),
		"obligation class":              RefuseObligation("expired"),
	} {
		var typed *model.Error
		if err == nil || errors.As(err, &typed) {
			t.Errorf("%s: %v is a typed refusal", name, err)
			continue
		}
		if _, ok := RefusalOf(err); ok {
			t.Errorf("%s: classified as a refusal", name)
		}
		if mapped := catalog.MapError(err); mapped.Data.Code != "internal_error" {
			t.Errorf("%s: mapped to %s, want internal_error", name, mapped.Data.Code)
		}
	}
}

func TestRefusalOfPassThrough(t *testing.T) {
	// The presence track's refusal shape (presence.Refusal) and a fence stop
	// pass through the writer unchanged and classify as they are.
	presence := &model.Error{Message: "human presence check required", NotRetryable: true,
		Data: model.ErrorData{Code: "human_presence_required", Details: map[string]any{"class": "replayed", "reason": "challenge_consumed"}}}
	stopped := &model.Error{Data: model.ErrorData{Code: "forbidden", Details: map[string]any{"reason": "stopped"}}}
	// The ordinary track's obligation refusal (gatestate.ObligationUnsatisfied).
	ordinary := &model.Error{Message: obligationMessage, NotRetryable: true,
		Data: model.ErrorData{Code: "precondition_failed", Hint: "no sealed gate decision route is installed", Details: map[string]any{"reason": "obligation_unsatisfied"}}}
	for name, tc := range map[string]struct {
		err  error
		want Refusal
	}{
		"presence replayed": {presence, Refusal{Code: CodeHumanPresenceRequired, Reason: "challenge_consumed", Class: "replayed"}},
		"fence stop":        {fmt.Errorf("commit: %w", stopped), Refusal{Code: CodeForbidden, Reason: "stopped"}},
		"ordinary obligation": {ordinary, Refusal{Code: CodePreconditionFailed, Reason: ReasonObligationUnsatisfied,
			Hint: "no sealed gate decision route is installed"}},
	} {
		got, ok := RefusalOf(tc.err)
		if !ok || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", name, got, ok, tc.want)
		}
	}
	for name, err := range map[string]error{
		"nil":            nil,
		"untyped":        errors.New("forbidden"),
		"write conflict": &model.Error{Data: model.ErrorData{Code: "write_conflict", Retryable: true}},
		"busy":           &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true}},
		"numeric reason": &model.Error{Data: model.ErrorData{Code: "forbidden", Details: map[string]any{"reason": 3}}},
		"object class":   &model.Error{Data: model.ErrorData{Code: "precondition_failed", Details: map[string]any{"reason": "x", "class": map[string]any{}}}},
		"nil typed":      (*model.Error)(nil),
	} {
		if got, ok := RefusalOf(err); ok {
			t.Errorf("%s: classified as %+v", name, got)
		}
	}
}

func TestRefusalObligationMatchesOrdinaryTrack(t *testing.T) {
	// The ordinary track recognizes an obligation refusal by code
	// precondition_failed and details.reason obligation_unsatisfied
	// (gatestate.IsObligationUnsatisfied); every class keeps that shape.
	isObligationUnsatisfied := func(err error) bool {
		var failure *model.Error
		if !errors.As(err, &failure) || failure == nil || failure.Data.Code != "precondition_failed" {
			return false
		}
		reason, _ := failure.Data.Details["reason"].(string)
		return reason == "obligation_unsatisfied"
	}
	for _, class := range []ObligationClass{ObligationDecisionMissing, ObligationDecisionFailed, ObligationConsumed, ObligationMismatch, ObligationPositiveLapsed} {
		err := RefuseObligation(class)
		if !isObligationUnsatisfied(err) {
			t.Errorf("%s is not recognized as the ordinary obligation refusal", class)
		}
		var typed *model.Error
		errors.As(err, &typed)
		if typed.Message != "obligated action requires a sealed successful gate decision" || typed.Data.Hint == "" {
			t.Errorf("%s: message %q, hint %q", class, typed.Message, typed.Data.Hint)
		}
	}
	for _, reason := range []Reason{ReasonEpochSettled, ReasonTallyFull} {
		if isObligationUnsatisfied(RefusePrecondition(reason)) {
			t.Errorf("%s is mistaken for an obligation refusal", reason)
		}
	}
}

func TestRefusalClassesClosed(t *testing.T) {
	for _, class := range []Class{ClassIssuer, ClassInstallation, ClassStatementClass, ClassPrincipalType, ClassField, ClassMembership,
		ClassCollapseUnsupported, ClassDutyUnknown, ClassExcluded, ClassInactive} {
		if !class.Valid() {
			t.Errorf("class %s is not valid", class)
		}
	}
	for _, class := range []Class{"", "inactive ", "stopped", "required"} {
		if class.Valid() {
			t.Errorf("class %q is valid", class)
		}
	}
	for _, class := range []ObligationClass{"", "missing", "lapsed"} {
		if class.Valid() {
			t.Errorf("obligation class %q is valid", class)
		}
	}
}
