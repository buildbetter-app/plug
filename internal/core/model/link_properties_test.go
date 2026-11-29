package model

import (
	"encoding/json"
	"reflect"
	"strings"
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

func TestValidateLinkPropertiesBoundsAndCanonicalJSON(t *testing.T) {
	tooDeep := json.RawMessage(`[[[[[[[[[true]]]]]]]]]`)
	tooLarge := json.RawMessage(`"` + strings.Repeat("x", LinkPropertyValueMaxBytes) + `"`)
	for name, properties := range map[string]LinkProperties{
		"key grammar": {"Upper": json.RawMessage(`true`)},
		"depth":       {"nested": tooDeep},
		"size":        {"large": tooLarge},
		"whitespace":  {"value": json.RawMessage(" true")},
		"map order":   {"value": json.RawMessage(`{"z":1,"a":2}`)},
	} {
		if err := ValidateLinkProperties(properties); err == nil {
			t.Fatalf("%s unexpectedly validated", name)
		}
	}
	if err := ValidateLinkProperties(LinkProperties{
		"value": json.RawMessage(`{"a":2,"z":1}`),
	}); err != nil {
		t.Fatalf("canonical object rejected: %v", err)
	}
}

func TestLinkPropertiesWireDecodeRejectsNoncanonicalValues(t *testing.T) {
	var op LinkOp
	if err := json.Unmarshal([]byte(`{"kind":"link","from":{"id":"a"},"to":{"id":"b"},"linkKind":"related","properties":{"value":{"z":1,"a":2}}}`), &op); err == nil {
		t.Fatal("wire decoder accepted noncanonical link properties")
	}
}

func TestLinkPropertiesOnlyAcceptOneExactDecimalSpelling(t *testing.T) {
	for _, raw := range []string{"1.0", "1e0", "1E+0", "-0", "0.0100", "1e99999999999999999999", "0e-100", "[1,1e0]"} {
		if err := ValidateLinkProperties(LinkProperties{"weight": json.RawMessage(raw)}); err == nil {
			t.Errorf("accepted alternate number spelling %s", raw)
		}
	}
	for _, raw := range []string{"1", "0", "-0.01", "9007199254740993000000000000000001.000000000001", "0." + strings.Repeat("0", 200) + "1"} {
		properties := LinkProperties{"weight": json.RawMessage(raw)}
		data, err := json.Marshal(properties)
		if err != nil {
			t.Fatal(err)
		}
		var decoded LinkProperties
		if err := json.Unmarshal(data, &decoded); err != nil || !reflect.DeepEqual(decoded, properties) {
			t.Errorf("exact decimal failed round trip: %s %v", raw, err)
		}
	}
}

func TestLinkOperationRejectsAmbiguousPropertyContainers(t *testing.T) {
	const base = `"kind":"link","from":{"id":"a"},"to":{"id":"b"},"linkKind":"waits-for"`
	for name, members := range map[string]string{
		"repeated":           `"properties":{"rank":1},"properties":{}`,
		"empty first":        `"properties":{},"properties":{"rank":1}`,
		"case alias":         `"Properties":{},"properties":{"rank":1}`,
		"escaped duplicate":  `"prope\u0072ties":{},"properties":{"rank":1}`,
		"null":               `"properties":null`,
		"metadata duplicate": `"metadata":{"gate":"all-children"},"metadata":{"gate":"any-children"}`,
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte("{" + base + "," + members + "}")
			for _, dst := range []any{new(LinkOp), new(Op)} {
				if err := json.Unmarshal(data, dst); err == nil {
					t.Fatalf("%T accepted %s", dst, data)
				}
			}
		})
	}
	var op LinkOp
	for _, members := range []string{
		`"properties":{"properties":"literal"},"metadata":{"gate":"any-children"}`,
		`"metadata":{"gate":"any-children"},"properties":{"properties":"literal"}`,
	} {
		if err := json.Unmarshal([]byte("{"+base+","+members+"}"), &op); err != nil ||
			string(op.Properties["properties"]) != `"literal"` || op.Metadata == nil || op.Metadata.Gate != "any-children" {
			t.Fatalf("valid members failed: %+v, %v", op, err)
		}
	}
	legacy := "{" + base + "}"
	if err := json.Unmarshal([]byte(legacy), &op); err != nil || op.Properties != nil {
		t.Fatalf("legacy decode: %+v, %v", op, err)
	}
	raw, err := json.Marshal(op)
	if err != nil || string(raw) != legacy {
		t.Fatalf("legacy encoding changed: %s, %v", raw, err)
	}
}

func TestLinkOperationRejectsShadowedReferenceArms(t *testing.T) {
	for _, raw := range []string{
		`{"kind":"link","from":{"key":"x","k\u0065y":"y"},"to":{"key":"z"},"linkKind":"related","properties":{"rank":1}}`,
		`{"kind":"link","from":{"id":"x","id":"y"},"to":{"key":"z"},"linkKind":"related"}`,
		`{"kind":"unlink","from":{"id":"a"},"to":{"id":"b","branch":1,"branch":0},"linkKind":"related"}`,
	} {
		for _, dst := range []any{new(LinkOp), new(Op)} {
			if err := json.Unmarshal([]byte(raw), dst); err == nil {
				t.Fatalf("%T accepted %s", dst, raw)
			}
		}
	}
}

func TestLinkOperationRequiresTypedIdentityMembers(t *testing.T) {
	for _, field := range []string{"kind", "linkKind", "from", "to"} {
		for _, value := range []string{"missing", "null", "123"} {
			t.Run(field+"/"+value, func(t *testing.T) {
				members := map[string]json.RawMessage{
					"kind":     json.RawMessage(`"link"`),
					"linkKind": json.RawMessage(`"related"`),
					"from":     json.RawMessage(`{"id":"a"}`),
					"to":       json.RawMessage(`{"key":"b"}`),
				}
				if value == "missing" {
					delete(members, field)
				} else {
					members[field] = json.RawMessage(value)
				}
				raw, err := json.Marshal(members)
				if err != nil {
					t.Fatal(err)
				}
				for _, dst := range []any{new(LinkOp), new(Op)} {
					if err := json.Unmarshal(raw, dst); err == nil {
						t.Fatalf("%T accepted %s", dst, raw)
					}
				}
			})
		}
	}
	for _, raw := range []string{
		`{"targetKind":"external","kind":"link","from":{"id":"a"},"to":{"key":"b"},"linkKind":"related"}`,
		`{"targetKind":"external","kind":"link","from":{"id":"a"},"to":{"id":"b","branch":1},"linkKind":"related"}`,
		`{"kind":"unlink","from":{"id":"a"},"to":{"id":"b"},"linkKind":"related","properties":{}}`,
	} {
		for _, dst := range []any{new(LinkOp), new(Op)} {
			if err := json.Unmarshal([]byte(raw), dst); err == nil {
				t.Fatalf("%T accepted %s", dst, raw)
			}
		}
	}
	for _, raw := range []string{
		`{"kind":"link","from":{"key":"a"},"to":{"key":"b"},"linkKind":"related"}`,
		`{"targetKind":"external","kind":"unlink","from":{"id":"a"},"to":{"id":"tracker/1"},"linkKind":"a\u0000b"}`,
		// The v1 public schema leaves empty strings to write-time validation.
		`{"kind":"link","from":{"id":"a"},"to":{"id":"b"},"linkKind":""}`,
	} {
		for _, dst := range []any{new(LinkOp), new(Op)} {
			if err := json.Unmarshal([]byte(raw), dst); err != nil {
				t.Fatalf("%T rejected %s: %v", dst, raw, err)
			}
			encoded, err := json.Marshal(dst)
			if err != nil || string(encoded) != raw {
				t.Fatalf("%T changed historical encoding %s to %s: %v", dst, raw, encoded, err)
			}
		}
	}
}
