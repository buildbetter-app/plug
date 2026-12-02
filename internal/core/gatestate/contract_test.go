package gatestate

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func TestInstanceCodecAndLockKey(t *testing.T) {
	i := Instance{
		Gate: model.RefByID("0000000002", model.Natural64(0)), Subject: model.RefByID("0000000001", model.Natural64(0)),
		Action: "deploy", Policy: "deploy_review", PolicyDigest: "a", Epoch: 1, WorkloadCommitment: "b",
		CreationRevision: model.Natural64(1), Duties: []Duty{{Name: "guarded_subject_author", Actor: model.PrincipalRef{Kind: "user", ID: "owner"}}},
		StatementClasses: []StatementClass{{Statement: "approve", Issuer: "people_idp"}},
	}
	raw, err := CanonicalBytes(i)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LockKeys(decoded)
	if err != nil || len(keys) != 2 || keys[0].Ref == nil || keys[1].Ref == nil {
		t.Fatalf("unexpected lock keys: %#v %v", keys, err)
	}
	observation, err := ObservationRef(decoded.Gate, 1, decoded.Duties[0].Actor, "approve")
	if err != nil || observation.ID == "" {
		t.Fatalf("observation ref: %v", err)
	}
}
