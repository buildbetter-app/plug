package presence_test

import (
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
)

func TestRequestDigestsRefuseInexactNumbers(t *testing.T) {
	for _, params := range []string{
		`{"epoch":9007199254740993}`,
		`{"ref":{"id":"r"},"expect":[{"revision":12345678901234567890}]}`,
		`{"x":0.1000000000000000055511151231257827021181583404541015625001}`,
		`{"x":1e400}`,
	} {
		if _, _, err := presence.RequestDigests(json.RawMessage(params)); err == nil {
			t.Errorf("accepted inexact number in %s", params)
		}
	}
	a, _, err := presence.RequestDigests(json.RawMessage(`{"epoch":1,"x":1.5,"y":-0,"z":1e3}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := presence.RequestDigests(json.RawMessage(`{"z":1000,"y":0,"x":1.50,"epoch":1.0}`))
	if err != nil || a != b {
		t.Fatalf("equal requests digest differently: %s %s %v", a, b, err)
	}
	c, _, _ := presence.RequestDigests(json.RawMessage(`{"epoch":9007199254740992}`))
	d, _, _ := presence.RequestDigests(json.RawMessage(`{"epoch":9007199254740990}`))
	if c == "" || c == d {
		t.Fatal("distinct exact numbers share a digest")
	}
	withMeta, _, _ := presence.RequestDigests(json.RawMessage(`{"epoch":1,"x":1.5,"y":0,"z":1000,"_meta":{"idempotencyKey":"k"},"humanPresence":{"mode":"verified_operation","challengeId":"c"}}`))
	if withMeta != a {
		t.Fatal("humanPresence or _meta changed the params digest")
	}
}

func TestBindingNormalizesBranchZeroRefs(t *testing.T) {
	var fromWire presence.GateBinding
	if err := json.Unmarshal([]byte(`{"ref":{"id":"rev-1"},"epoch":1,"statement":"approve","policyDigest":"p","workloadDigest":"w"}`), &fromWire); err != nil {
		t.Fatal(err)
	}
	built := fromWire
	built.Ref = model.RefByID("rev-1", model.Natural64(0))
	actor := model.PrincipalRef{Kind: "user", ID: "user:hum-a"}
	a := presence.Binding{Method: "gate.attest", Actor: actor, Person: model.RefByID("hum-a", model.Natural64(0)), Gate: &fromWire}
	b := presence.Binding{Method: "gate.attest", Actor: actor, Person: model.Ref{ID: "hum-a"}, Gate: &built}
	if !a.Equal(b) {
		t.Fatal("a wire-decoded gate ref and a Go-built branch-zero ref bind differently")
	}
	other := built
	other.Ref = model.RefByID("rev-2", model.Natural64(0))
	b.Gate = &other
	if a.Equal(b) {
		t.Fatal("different gate refs bind equally")
	}
}

func TestCarrierParsing(t *testing.T) {
	if _, err := presence.RequireCarrier(nil); err == nil {
		t.Fatal("absent carrier accepted")
	} else if class, reason, _ := presence.RefusalOf(err); class != presence.ClassRequired || reason != "carrier_absent" {
		t.Fatalf("absent carrier refusal %s/%s", class, reason)
	}
	for _, raw := range []string{`{"mode":"presence_check","challengeId":"abc"}`, `{"mode":"verified_operation","challengeId":"abc","proof":"x"}`, `{"mode":"verified_operation"}`, `[]`} {
		if _, err := presence.RequireCarrier(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted carrier %s", raw)
		}
	}
	c, err := presence.RequireCarrier(json.RawMessage(`{"mode":"verified_operation","challengeId":"abc_DEF-123"}`))
	if err != nil || c.ChallengeID != "abc_DEF-123" {
		t.Fatalf("carrier %+v %v", c, err)
	}
}
