package gatestate

import (
	"context"
	"errors"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func TestDefaultObligationHookRefusesTyped(t *testing.T) {
	request := ObligationRequest{
		Subject: model.RefByID("0000000001", model.Natural64(0)), SubjectType: "release", Action: "deploy",
		Policy: "deploy_review", PolicyDigest: "a", Relation: "review_gate", FromStatus: "staged", ToStatus: "shipped",
		Actor: model.PrincipalRef{Kind: "user", ID: "owner"}, SubjectRevision: model.Natural64(3),
	}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	var hook ObligationHook = RefuseObligations{}
	if keys, err := hook.PlanObligation(context.Background(), nil, request); err == nil || keys != nil {
		t.Fatalf("default plan admitted an obligation: %v %v", keys, err)
	}
	_, err := hook.ConsumeObligation(context.Background(), nil, request)
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != ObligationCode {
		t.Fatalf("default consume error = %v", err)
	}
}

func TestConsumptionRefIsDeterministicAndDistinct(t *testing.T) {
	subject := model.RefByID("0000000001", model.Natural64(0))
	gate := model.RefByID("0000000002", model.Natural64(0))
	a, err := ConsumptionRef(subject, "deploy", gate, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ConsumptionRef(subject, "deploy", gate, 1)
	c, _ := ConsumptionRef(subject, "deploy", gate, 2)
	d, _ := ConsumptionRef(subject, "deploy", model.RefByID("0000000003", model.Natural64(0)), 1)
	if a != b || a == c || a == d || a.ID == "" {
		t.Fatalf("consumption refs: %v %v %v %v", a, b, c, d)
	}
	decision, _ := DecisionRef(gate, 1)
	if a == decision {
		t.Fatal("consumption and decision keys collide")
	}
	if _, err := ConsumptionLock(subject, "", gate, 1); err == nil {
		t.Fatal("empty action admitted")
	}
	bad := request()
	bad.Relation, bad.Self = "review_gate", true
	if bad.Validate() == nil {
		t.Fatal("self and relation admitted together")
	}
}

func request() ObligationRequest {
	return ObligationRequest{
		Subject: model.RefByID("0000000001", model.Natural64(0)), SubjectType: "release", Action: "deploy",
		Policy: "deploy_review", PolicyDigest: "a", Relation: "review_gate", FromStatus: "staged", ToStatus: "shipped",
		Actor: model.PrincipalRef{Kind: "user", ID: "owner"}, SubjectRevision: model.Natural64(3),
	}
}
