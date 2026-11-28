package model

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestLinkPropertiesRoundTripAndClone(t *testing.T) {
	properties := LinkProperties{
		"home": json.RawMessage(`true`),
		"role": json.RawMessage(`"primary"`),
	}
	value := LinkOp{
		Kind:       OpLink,
		From:       RefByID("item", Natural64(0)),
		To:         RefByID("project", Natural64(0)),
		LinkKind:   "scope",
		Properties: properties,
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded LinkOp
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded.Properties, properties) {
		t.Fatalf("properties changed across wire round trip: %#v", decoded.Properties)
	}
	clone := properties.Clone()
	clone["role"][0] = 'x'
	if string(properties["role"]) != `"primary"` {
		t.Fatalf("clone aliases property bytes: %s", properties["role"])
	}
}

func TestValidateLinkPropertiesRejectsMalformedValues(t *testing.T) {
	cases := []LinkProperties{
		{"": json.RawMessage(`true`)},
		{"home": nil},
		{"home": json.RawMessage(`{`)},
	}
	for _, properties := range cases {
		if err := ValidateLinkProperties(properties); err == nil {
			t.Fatalf("expected invalid properties to fail: %#v", properties)
		}
	}
	if err := validateLink(LinkOp{
		Kind:       OpUnlink,
		To:         RefByID("project", Natural64(0)),
		Properties: LinkProperties{"home": json.RawMessage(`true`)},
	}); err == nil {
		t.Fatal("unlink with properties unexpectedly validated")
	}
}
