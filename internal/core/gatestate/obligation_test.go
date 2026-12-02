package gatestate

import (
	"context"
	"errors"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func obligationRequest() ObligationRequest {
	return ObligationRequest{
		Subject: model.RefByID("0000000001", model.Natural64(0)), SubjectType: "release", Action: "deploy",
		Policy: "deploy_review", PolicyDigest: "a", Relation: "review_gate", FromStatus: "staged", ToStatus: "shipped",
		Actor: model.PrincipalRef{Kind: "user", ID: "owner"}, SubjectRevision: model.Natural64(3),
	}
}

func TestDefaultObligationHookRefusesTyped(t *testing.T) {
	request := obligationRequest()
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	var hook ObligationHook = RefuseObligations{}
	if locks, err := hook.PlanObligation(context.Background(), nil, request); err == nil || locks != nil || !IsObligationUnsatisfied(err) {
		t.Fatalf("default plan admitted an obligation: %v %v", locks, err)
	}
	_, err := hook.ConsumeObligation(context.Background(), nil, request)
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != ObligationErrorCode || typed.Data.Code.Validate() != nil || !typed.NotRetryable {
		t.Fatalf("default consume error = %#v", err)
	}
	if typed.Data.Details["reason"] != ObligationReason || !IsObligationUnsatisfied(err) {
		t.Fatalf("details = %#v", typed.Data.Details)
	}
}

func TestObligationRequestValidation(t *testing.T) {
	for name, mutate := range map[string]func(*ObligationRequest){
		"self and relation": func(r *ObligationRequest) { r.Self = true },
		"neither arm":       func(r *ObligationRequest) { r.Relation = "" },
		"missing policy":    func(r *ObligationRequest) { r.Policy = "" },
		"zero revision":     func(r *ObligationRequest) { r.SubjectRevision = model.Natural64(0) },
		"key subject":       func(r *ObligationRequest) { r.Subject = model.RefByKey("s") },
		"missing actor":     func(r *ObligationRequest) { r.Actor = model.PrincipalRef{} },
	} {
		request := obligationRequest()
		mutate(&request)
		if request.Validate() == nil {
			t.Fatalf("%s admitted", name)
		}
	}
}
