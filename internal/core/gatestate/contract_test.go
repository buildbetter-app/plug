package gatestate

import (
	"bytes"
	"encoding/json"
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

// Sealed workload values keep their exact JSON text through both codecs:
// integers beyond float64 precision, non-canonical spellings and values out
// of float64 range would otherwise read back changed (or not at all) and the
// workload commitment could not be recomputed from a read-back instance.
func TestWorkloadNumbersRoundTripExactly(t *testing.T) {
	sealed := map[string]json.Number{
		"beyond_float64": "9007199254740993",
		"beyond_int64":   "12345678901234567890",
		"spelled_float":  "1.0",
		"exponent":       "1E2",
		"large_exponent": "1e21",
		"out_of_range":   "1e400",
	}
	instance := sealedInstance()
	instance.WorkloadInputs = map[string]any{}
	for name, value := range sealed {
		instance.WorkloadInputs[name] = value
	}
	canonical, err := CanonicalBytes(instance)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := EncodeInstance(instance)
	if err != nil {
		t.Fatal(err)
	}
	fromCanonical, err := Decode(canonical)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	fromPayload, err := DecodeInstance(payload)
	if err != nil {
		t.Fatalf("DecodeInstance: %v", err)
	}
	for codec, decoded := range map[string]Instance{"Decode": fromCanonical, "DecodeInstance": fromPayload} {
		for name, want := range sealed {
			got, ok := decoded.WorkloadInputs[name].(json.Number)
			if !ok || got != want {
				t.Fatalf("%s %s = %#v (%T), want json.Number %s", codec, name, decoded.WorkloadInputs[name], decoded.WorkloadInputs[name], want)
			}
		}
		again, err := CanonicalBytes(decoded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, canonical) {
			t.Fatalf("%s round trip changed the sealed bytes:\n got %s\nwant %s", codec, again, canonical)
		}
	}
}
