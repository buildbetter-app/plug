package edition2

import (
	"encoding/json"
	"testing"
)

func TestV1ExtensionDocumentIsOwnedAndWellFormed(t *testing.T) {
	doc := V1ExtensionDocument()
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(doc, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"format", "statuses", "workflows", "types", "guards", "edge_kinds", "attestation_policies"} {
		if _, ok := decoded[member]; !ok {
			t.Fatalf("missing member %s", member)
		}
	}
	doc[0] = 'x'
	if V1ExtensionDocument()[0] != '{' {
		t.Fatal("V1ExtensionDocument returned shared bytes")
	}
}
