package gatestate

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func sealedInstance() Instance {
	return Instance{
		Gate: model.RefByID("0000000002", model.Natural64(0)), Subject: model.RefByID("0000000001", model.Natural64(0)),
		Action: "deploy", Policy: "deploy_review", PolicyDigest: "a", Epoch: 1, WorkloadCommitment: "b",
		CreationRevision: model.Natural64(1), Duties: []Duty{{Name: "guarded_subject_author", Actor: model.PrincipalRef{Kind: "user", ID: "owner"}}},
		StatementClasses: []StatementClass{{Statement: "approve", Issuer: "people_idp"}},
	}
}

func TestInstanceCodec(t *testing.T) {
	i := sealedInstance()
	raw, err := CanonicalBytes(i)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Gate != i.Gate || decoded.Epoch != 1 || decoded.Duties[0].Name != "guarded_subject_author" {
		t.Fatalf("decoded instance %#v", decoded)
	}
	for name, mutate := range map[string]func(*Instance){
		"zero epoch":         func(i *Instance) { i.Epoch = 0 },
		"zero revision":      func(i *Instance) { i.CreationRevision = model.Natural64(0) },
		"key gate":           func(i *Instance) { i.Gate = model.RefByKey("g") },
		"branch subject":     func(i *Instance) { i.Subject = model.RefByID("0000000001", model.Natural64(2)) },
		"sponsor mismatch":   func(i *Instance) { i.Duties[0].SponsorPresent = true },
		"duplicate class":    func(i *Instance) { i.StatementClasses = append(i.StatementClasses, i.StatementClasses[0]) },
		"missing commitment": func(i *Instance) { i.WorkloadCommitment = " " },
	} {
		bad := sealedInstance()
		bad.Duties = append([]Duty(nil), bad.Duties...)
		mutate(&bad)
		if _, err := CanonicalBytes(bad); err == nil {
			t.Fatalf("%s admitted", name)
		}
	}
	if _, err := Decode(append(raw, []byte(`{}`)...)); err == nil {
		t.Fatal("trailing JSON admitted")
	}
	if _, err := Decode([]byte(`{"gate":{"id":"0000000002"},"extra":1}`)); err == nil {
		t.Fatal("unknown member admitted")
	}
}
