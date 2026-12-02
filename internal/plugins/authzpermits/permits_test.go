package authzpermits

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

func testNamespace() authz.Namespace {
	return authz.Namespace{StoreID: "store", Incarnation: "inc", InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
}

func TestTupleValidationRefusesWildcardShapes(t *testing.T) {
	project := model.RefByID("project-a", model.Natural64(0))
	author := Principal{Kind: "agent", ID: "agent-a", Sponsor: &Principal{Kind: "user", ID: "user-a"}}
	valid := []Tuple{
		{Principal: author, Action: authz.Create, Type: "release", Project: project},
		{Principal: author, Action: authz.Transition, Type: "brief", Project: project, TransitionAction: "publish"},
		{Principal: Principal{Kind: "service", ID: "ci"}, Action: authz.Attest, Type: "review", Project: project, Statement: "ci_pass", Issuer: "build_issuer"},
	}
	if _, err := New(testNamespace(), valid); err != nil {
		t.Fatal(err)
	}
	invalid := []Tuple{
		{Principal: author, Action: authz.Create, Type: "", Project: project},
		{Principal: author, Action: authz.Create, Type: "release", Project: model.RefByKey("project-a")},
		{Principal: author, Action: authz.Create, Type: "release", Project: project, TransitionAction: "publish"},
		{Principal: author, Action: authz.Transition, Type: "brief", Project: project},
		{Principal: author, Action: authz.Attest, Type: "review", Project: project, Statement: "approve"},
		{Principal: author, Action: authz.Modify, Type: "release", Project: project},
		{Principal: Principal{Kind: "user", ID: "u", Sponsor: &Principal{Kind: "user", ID: "v"}}, Action: authz.Create, Type: "release", Project: project},
		{Principal: Principal{Kind: "team", ID: "t"}, Action: authz.Create, Type: "release", Project: project},
	}
	for i, tuple := range invalid {
		if _, err := New(testNamespace(), []Tuple{tuple}); err == nil {
			t.Fatalf("invalid tuple %d admitted", i)
		}
	}
	if _, err := New(testNamespace(), []Tuple{valid[0], valid[0]}); err == nil {
		t.Fatal("duplicate tuple admitted")
	}
}
